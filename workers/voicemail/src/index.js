const TWILIO_HOST_RE = /^api(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?){0,2}\.twilio\.com$/i;
const IP_LITERAL_HOST_RE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[.*\])$/;
const LOCAL_HOST_RE = /(?:^|\.)(?:localhost|local|localdomain|internal|home\.arpa)$/i;
const CALL_SID_RE = /^CA[0-9a-fA-F]{32}$/;
const RECORDING_SID_RE = /^RE[0-9a-fA-F]{32}$/;
const ACCOUNT_SID_RE = /^AC[0-9a-fA-F]{32}$/;
const SIP_URI_RE = /^sips?:[^\x00-\x20\x7f<>"]+$/i;
const EMAIL_ADDR_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const HAS_CONTROL_CHARS_RE = /[\x00-\x1f\x7f\u2028\u2029]/;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f\u2028\u2029]+/g;
const URL_IN_ERROR_RE = /https?:\/\/\S+/gi;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const RETRYABLE_STATUSES = new Set([404, 408, 429, 500, 502, 503, 504]);

// Reject oversized webhook POST bodies before auth/parsing to prevent unauthenticated memory exhaustion.
export const MAX_WEBHOOK_BODY_BYTES = 64 * 1024;

// Cloudflare Email Sending caps total message size at 25 MiB (and common mail providers at 25 MB).
// Keeping raw audio <= 15 MiB leaves comfortable headroom for Base64 wire encoding (~20 MiB) + headers.
export const MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024;
const MAX_REDIRECTS = 3;

// Twilio enforces a 15-second webhook timeout; keep download + lookup inside an 11s budget
// so env.EMAIL.send() still has headroom to complete cleanly.
export const OVERALL_DEADLINE_MS = 11_000;
const PER_ATTEMPT_TIMEOUT_MS = 4_500;
const CALL_LOOKUP_TIMEOUT_MS = 3_000;
const RETRY_DELAYS_MS = [1_000, 1_500];
const MAX_SUBJECT_LENGTH = 160;

const TWIML_OK = '<?xml version="1.0" encoding="UTF-8"?><Response><Hangup/></Response>';
const TWIML_NOOP = '<?xml version="1.0" encoding="UTF-8"?><Response/>';
const TWIML_GOODBYE =
  '<?xml version="1.0" encoding="UTF-8"?>\n' +
  '<Response>\n' +
  '  <Say voice="Polly.Emma-Neural" language="en-GB">Thank you. Goodbye.</Say>\n' +
  '  <Hangup />\n' +
  '</Response>';
const VOICEMAIL_GREETING =
  'The person you are calling is currently unavailable. Please leave a message after the beep, and hang up when finished.';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function xmlResponse(body, status = 200) {
  return new Response(body, {
    status,
    headers: { 'Content-Type': 'application/xml; charset=utf-8' },
  });
}

function escapeXml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function base64ToBytes(b64) {
  try {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function bytesToHex(bytes) {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function timingSafeEqualStrings(a, b) {
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  if (aBytes.length !== bBytes.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

export function sanitizeHeaderValue(value, maxLength = MAX_SUBJECT_LENGTH) {
  if (typeof value !== 'string' && typeof value !== 'number') {
    return '';
  }
  return String(value).replace(CONTROL_CHARS_RE, ' ').trim().slice(0, maxLength);
}

export function sanitizeErrorMessage(err) {
  const raw = err instanceof Error ? err.message : String(err ?? 'Unknown error');
  return raw.replace(URL_IN_ERROR_RE, '[redacted-url]').replace(CONTROL_CHARS_RE, ' ').trim();
}

function isValidEmailConfig(value) {
  return (
    typeof value === 'string' &&
    value.length <= 254 &&
    !HAS_CONTROL_CHARS_RE.test(value) &&
    EMAIL_ADDR_RE.test(value)
  );
}

function basicAuthHeader(accountSid, authToken) {
  return `Basic ${btoa(`${accountSid}:${authToken}`)}`;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatMiB(bytes) {
  return (Math.ceil((bytes / (1024 * 1024)) * 10) / 10).toFixed(1);
}

/**
 * Streams a Fetch Request/Response body into a Uint8Array while enforcing a hard byte limit.
 * Cancels the stream immediately if accumulated bytes exceed `maxBytes`.
 */
async function readBodyBytesWithLimit(message, maxBytes) {
  const contentLengthHeader = message.headers?.get?.('Content-Length');
  if (contentLengthHeader) {
    const declaredSize = Number(contentLengthHeader);
    if (Number.isFinite(declaredSize) && declaredSize > maxBytes) {
      await message.body?.cancel?.();
      return { ok: false, exceeded: true, declared: true, byteLength: declaredSize };
    }
  }

  if (!message.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }

  const reader = message.body.getReader();
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { ok: false, exceeded: true, declared: false, byteLength: total };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: combined };
}

/**
 * Builds candidate URLs mirroring twilio-node's standard-port (:443/:80) normalization
 * so HMAC verification interoperates whether Twilio includes or omits the default port.
 */
function buildSignatureCandidateUrls(url) {
  const candidates = [url];
  const match = /^(https?:\/\/)([^/?#]+)(.*)$/i.exec(url);
  if (!match) {
    return candidates;
  }
  const [, scheme, authority, rest] = match;
  const defaultPort = scheme.toLowerCase() === 'https://' ? '443' : '80';
  const portSuffix = `:${defaultPort}`;
  if (authority.endsWith(portSuffix)) {
    candidates.push(`${scheme}${authority.slice(0, -portSuffix.length)}${rest}`);
  } else if (!/:[0-9]+$/.test(authority)) {
    candidates.push(`${scheme}${authority}${portSuffix}${rest}`);
  }
  return candidates;
}

/**
 * Validates Twilio's X-Twilio-Signature header using native Web Crypto HMAC-SHA1 verification.
 * Supports standard form-encoded webhooks and JSON webhooks with `?bodySHA256=<hex>`.
 */
export async function validateTwilioSignature({
  url,
  authToken,
  signature,
  formParams = null,
  rawBody = null,
  rawBodyBytes = null,
}) {
  if (!url || !authToken || !signature) {
    return false;
  }

  const signatureBytes = base64ToBytes(signature.trim());
  if (!signatureBytes || signatureBytes.byteLength !== 20) {
    return false;
  }

  let paramSuffix = '';

  if (formParams) {
    const grouped = new Map();
    for (const [k, v] of formParams.entries()) {
      let values = grouped.get(k);
      if (!values) {
        values = new Set();
        grouped.set(k, values);
      }
      values.add(v);
    }

    // Twilio requires ASCII / UTF-16 code-unit sorting (standard JS Array.sort),
    // deduplicating identical repeated values for the same key.
    const sortedKeys = [...grouped.keys()].sort();
    for (const key of sortedKeys) {
      const sortedValues = [...grouped.get(key)].sort();
      for (const val of sortedValues) {
        paramSuffix += key + val;
      }
    }
  } else if (rawBodyBytes !== null || rawBody !== null) {
    let parsedUrl;
    try {
      parsedUrl = new URL(url);
    } catch {
      return false;
    }
    const expectedBodyHash = parsedUrl.searchParams.get('bodySHA256');
    if (!expectedBodyHash) {
      return false;
    }
    const wireBytes = rawBodyBytes ?? encoder.encode(rawBody);
    const digest = await crypto.subtle.digest('SHA-256', wireBytes);
    const actualBodyHash = bytesToHex(new Uint8Array(digest));
    if (!timingSafeEqualStrings(actualBodyHash, expectedBodyHash.toLowerCase())) {
      return false;
    }
  }

  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(authToken),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['verify'],
  );

  for (const candidateUrl of buildSignatureCandidateUrls(url)) {
    const verified = await crypto.subtle.verify(
      'HMAC',
      key,
      signatureBytes,
      encoder.encode(candidateUrl + paramSuffix),
    );
    if (verified) {
      return true;
    }
  }
  return false;
}

/**
 * Authenticates and parses an incoming Twilio POST webhook request.
 * Fails fast on missing signature, unsupported media type, or oversized body before reading.
 */
async function parseAuthenticatedTwilioPost(
  request,
  { accountSid, authToken, requireAccountSid = false, maxBodyBytes = MAX_WEBHOOK_BODY_BYTES },
) {
  const signature = request.headers.get('X-Twilio-Signature');
  if (!signature || !signature.trim()) {
    return { error: new Response('Forbidden', { status: 403 }) };
  }

  const rawContentType = request.headers.get('Content-Type') || '';
  const mediaType = rawContentType.split(';', 1)[0].trim().toLowerCase();
  if (mediaType !== 'application/x-www-form-urlencoded' && mediaType !== 'application/json') {
    return { error: new Response('Unsupported Media Type', { status: 415 }) };
  }

  const bodyRead = await readBodyBytesWithLimit(request, maxBodyBytes);
  if (!bodyRead.ok) {
    return { error: new Response('Payload Too Large', { status: 413 }) };
  }
  const rawBody = decoder.decode(bodyRead.bytes);

  let event;
  let signatureValid = false;

  if (mediaType === 'application/x-www-form-urlencoded') {
    const formParams = new URLSearchParams(rawBody);
    signatureValid = await validateTwilioSignature({
      url: request.url,
      authToken,
      signature,
      formParams,
    });
    event = Object.fromEntries(formParams.entries());
  } else {
    signatureValid = await validateTwilioSignature({
      url: request.url,
      authToken,
      signature,
      rawBodyBytes: bodyRead.bytes,
    });
    if (signatureValid) {
      try {
        const parsed = JSON.parse(rawBody);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return { error: new Response('Invalid JSON object', { status: 400 }) };
        }
        event = parsed;
      } catch {
        return { error: new Response('Malformed JSON', { status: 400 }) };
      }
    }
  }

  if (!signatureValid) {
    return { error: new Response('Forbidden', { status: 403 }) };
  }

  if (requireAccountSid) {
    if (event.AccountSid !== accountSid) {
      return { error: new Response('Forbidden', { status: 403 }) };
    }
  } else if (event.AccountSid !== undefined && event.AccountSid !== accountSid) {
    return { error: new Response('Forbidden', { status: 403 }) };
  }

  return { event };
}

/**
 * Validates and normalizes a Twilio RecordingUrl to prevent SSRF and credential exfiltration.
 * Returns a normalized HTTPS `.mp3` URL strictly scoped to the configured Twilio Account SID.
 */
export function parseValidatedRecordingUrl(rawRecordingUrl, accountSid) {
  if (!rawRecordingUrl || typeof rawRecordingUrl !== 'string' || !accountSid || !ACCOUNT_SID_RE.test(accountSid)) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(rawRecordingUrl.trim());
  } catch {
    return null;
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.port !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    return null;
  }

  if (!TWILIO_HOST_RE.test(parsed.hostname)) {
    return null;
  }

  const normalizedPath = parsed.pathname.replace(/\.(mp3|wav)$/i, '') + '.mp3';
  const prefix = `/2010-04-01/Accounts/${accountSid}/Recordings/`;
  if (!normalizedPath.startsWith(prefix)) {
    return null;
  }

  const recordingPart = normalizedPath.slice(prefix.length, -4);
  if (!RECORDING_SID_RE.test(recordingPart)) {
    return null;
  }

  parsed.pathname = normalizedPath;
  return parsed;
}

/**
 * Downloads the MP3 recording from Twilio, stripping Basic Auth on redirects
 * (Twilio redirects to signed S3/CDN URLs), streaming with a hard byte limit,
 * and retrying briefly inside a shared overall deadline budget.
 */
export async function downloadRecording(
  recordingUrl,
  {
    accountSid,
    authToken,
    fetchImpl = fetch,
    sleepImpl = sleep,
    nowImpl = Date.now,
    maxBytes = MAX_ATTACHMENT_BYTES,
    retryDelaysMs = RETRY_DELAYS_MS,
    deadlineMs = nowImpl() + OVERALL_DEADLINE_MS,
  },
) {
  const auth = basicAuthHeader(accountSid, authToken);
  const totalAttempts = retryDelaysMs.length + 1;
  let lastReason = 'Unknown download error';

  for (let attempt = 0; attempt < totalAttempts; attempt++) {
    const remainingBeforeAttempt = deadlineMs - nowImpl();
    if (remainingBeforeAttempt <= 250) {
      lastReason = 'Recording download timed out';
      break;
    }

    try {
      let currentUrl = recordingUrl.toString();
      let sendAuth = true;
      let response = null;

      for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
        const remaining = deadlineMs - nowImpl();
        if (remaining <= 200) {
          return { ok: false, reason: 'Recording download timed out' };
        }

        const headers = sendAuth ? { Authorization: auth } : {};
        response = await fetchImpl(currentUrl, {
          method: 'GET',
          headers,
          redirect: 'manual',
          signal: AbortSignal.timeout(Math.min(PER_ATTEMPT_TIMEOUT_MS, remaining)),
        });

        if (REDIRECT_STATUSES.has(response.status)) {
          const location = response.headers.get('Location');
          await response.body?.cancel?.();
          if (!location) {
            return { ok: false, reason: `Redirect (${response.status}) missing Location header` };
          }
          let nextUrl;
          try {
            nextUrl = new URL(location, currentUrl);
          } catch {
            return { ok: false, reason: 'Blocked malformed redirect URL' };
          }
          const redirectHost = nextUrl.hostname.replace(/\.+$/, '');
          if (
            nextUrl.protocol !== 'https:' ||
            nextUrl.username !== '' ||
            nextUrl.password !== '' ||
            nextUrl.port !== '' ||
            !redirectHost.includes('.') ||
            IP_LITERAL_HOST_RE.test(redirectHost) ||
            LOCAL_HOST_RE.test(redirectHost)
          ) {
            return { ok: false, reason: 'Blocked unsafe redirect URL' };
          }
          currentUrl = nextUrl.toString();
          // Never forward Twilio master credentials to redirect targets (e.g. signed media CDN/S3).
          sendAuth = false;
          continue;
        }
        break;
      }

      if (!response) {
        lastReason = 'No HTTP response received';
      } else if (REDIRECT_STATUSES.has(response.status)) {
        return { ok: false, reason: 'Too many redirects while downloading recording' };
      } else if (response.ok) {
        const streamed = await readBodyBytesWithLimit(response, maxBytes);
        if (!streamed.ok) {
          const sizeLabel = streamed.declared
            ? `${formatMiB(streamed.byteLength)} MiB`
            : `>${formatMiB(maxBytes)} MiB`;
          return {
            ok: false,
            reason: `Recording is too large to attach (${sizeLabel}; limit is ${formatMiB(maxBytes)} MiB)`,
          };
        }
        if (streamed.bytes.byteLength === 0) {
          return { ok: false, reason: 'Recording file was empty (0 bytes)' };
        }

        return {
          ok: true,
          data: streamed.bytes.buffer,
          byteLength: streamed.bytes.byteLength,
        };
      } else {
        await response.body?.cancel?.();
        lastReason = `Twilio returned HTTP ${response.status}`;
        if (!RETRYABLE_STATUSES.has(response.status)) {
          return { ok: false, reason: lastReason };
        }
      }
    } catch (err) {
      lastReason = sanitizeErrorMessage(err);
    }

    if (attempt < retryDelaysMs.length) {
      const delay = retryDelaysMs[attempt];
      const remaining = deadlineMs - nowImpl();
      if (remaining <= delay + 500) {
        break;
      }
      await sleepImpl(delay);
    }
  }

  return { ok: false, reason: lastReason };
}

/**
 * Best-effort lookup of From/To on Twilio's Call resource so recordingStatusCallback
 * does not need to expose phone numbers in URL query parameters.
 */
async function enrichCallParties(
  callSid,
  apiHost,
  { accountSid, authToken, fetchImpl = fetch, nowImpl = Date.now, deadlineMs = nowImpl() + CALL_LOOKUP_TIMEOUT_MS },
) {
  if (typeof callSid !== 'string' || !CALL_SID_RE.test(callSid) || !TWILIO_HOST_RE.test(apiHost)) {
    return {};
  }
  const remaining = deadlineMs - nowImpl();
  if (remaining <= 300) {
    return {};
  }

  const url = `https://${apiHost}/2010-04-01/Accounts/${accountSid}/Calls/${callSid}.json`;
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: { Authorization: basicAuthHeader(accountSid, authToken) },
      redirect: 'manual',
      signal: AbortSignal.timeout(Math.min(CALL_LOOKUP_TIMEOUT_MS, remaining)),
    });
    if (!res.ok) {
      await res.body?.cancel?.();
      console.error(`Twilio Call lookup failed with HTTP ${res.status}`);
      return {};
    }
    const call = await res.json();
    return {
      from: typeof call?.from === 'string' ? call.from : '',
      to: typeof call?.to === 'string' ? call.to : '',
    };
  } catch (err) {
    console.error(`Twilio Call lookup error: ${sanitizeErrorMessage(err)}`);
    return {};
  }
}

function formatCallerLocation(event) {
  const parts = [event.FromCity, event.FromState, event.FromCountry]
    .map((p) => sanitizeHeaderValue(p, 64))
    .filter(Boolean);
  return parts.length > 0 ? parts.join(', ') : '';
}

export function buildEmailMessage({
  mailFrom,
  mailTo,
  event,
  recordingSid,
  downloadResult,
}) {
  const fromNumber = sanitizeHeaderValue(event.From, 64) || 'Unknown Number';
  const toNumber = sanitizeHeaderValue(event.To, 64);
  const location = formatCallerLocation(event);
  const duration = sanitizeHeaderValue(event.RecordingDuration, 16);
  const transcriptText = typeof event.TranscriptionText === 'string' ? event.TranscriptionText.trim() : '';
  const transcriptionStatus = typeof event.TranscriptionStatus === 'string' ? event.TranscriptionStatus.trim().toLowerCase() : '';

  const lines = [`You received a new voicemail from ${fromNumber}.`, ''];
  lines.push(`From: ${location ? `${fromNumber} (${location})` : fromNumber}`);
  if (toNumber) {
    lines.push(`To: ${toNumber}`);
  }
  if (duration) {
    lines.push(`Duration: ${duration}s`);
  }
  if (recordingSid) {
    lines.push(`Recording SID: ${recordingSid}`);
  }

  if (transcriptText) {
    lines.push('', 'Transcript:', transcriptText);
  } else if (transcriptionStatus === 'failed') {
    lines.push('', 'Transcript:', '(Twilio transcription failed for this recording.)');
  }

  let attachments;
  if (downloadResult?.ok) {
    const filename = recordingSid ? `voicemail-${recordingSid.slice(0, 10)}.mp3` : 'voicemail.mp3';
    const sizeKb = Math.max(1, Math.round(downloadResult.byteLength / 1024));
    lines.push('', `Audio attached: ${filename} (${sizeKb} KB).`);
    attachments = [
      {
        content: downloadResult.data,
        filename,
        type: 'audio/mpeg',
        disposition: 'attachment',
      },
    ];
  } else {
    const reason = downloadResult?.reason || 'No recording URL was provided by Twilio.';
    lines.push('', `Audio attachment unavailable: ${reason}`);
    if (recordingSid) {
      lines.push('Check the Twilio Console under Monitor -> Logs -> Calls/Recordings using the Recording SID above.');
    }
  }

  const msg = {
    to: mailTo,
    from: mailFrom,
    subject: sanitizeHeaderValue(`Voicemail from ${fromNumber}`, MAX_SUBJECT_LENGTH),
    text: lines.join('\n'),
  };
  if (attachments) {
    msg.attachments = attachments;
  }
  return msg;
}

/**
 * Handles inbound Twilio voice calls (`POST /inbound`):
 * 1. Initial call: rings the configured SIP endpoint for 20s (`action="/inbound?step=dialed"`).
 * 2. `?step=dialed`: hangs up if answered/canceled, otherwise plays greeting and records voicemail
 *    (`action="/inbound?step=recorded"`, `recordingStatusCallback="/voicemail"`).
 * 3. `?step=recorded`: says goodbye and hangs up (never loops back to dial).
 */
export async function handleInboundCall(request, env) {
  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', {
      status: 405,
      headers: { Allow: 'POST' },
    });
  }

  const accountSid = typeof env?.TWILIO_ACCOUNT_SID === 'string' ? env.TWILIO_ACCOUNT_SID.trim() : '';
  const authToken = typeof env?.TWILIO_AUTH_TOKEN === 'string' ? env.TWILIO_AUTH_TOKEN.trim() : '';
  const sipUri = typeof env?.TWILIO_SIP_URI === 'string' ? env.TWILIO_SIP_URI.trim() : '';

  const missing = [];
  if (!ACCOUNT_SID_RE.test(accountSid)) missing.push('TWILIO_ACCOUNT_SID');
  if (!authToken) missing.push('TWILIO_AUTH_TOKEN');
  if (!sipUri || !SIP_URI_RE.test(sipUri)) missing.push('TWILIO_SIP_URI');
  if (missing.length > 0) {
    console.error(`Missing or invalid inbound Worker secrets: ${missing.join(', ')}`);
    return new Response('Server misconfigured', { status: 500 });
  }

  const authResult = await parseAuthenticatedTwilioPost(request, {
    accountSid,
    authToken,
    requireAccountSid: true,
  });
  if (authResult.error) {
    return authResult.error;
  }
  const { event } = authResult;

  const step = new URL(request.url).searchParams.get('step') || '';

  // Phase 3: explicit ?step=recorded (including silence timeout / empty recording) -> say goodbye and hang up.
  if (step === 'recorded') {
    return xmlResponse(TWIML_GOODBYE);
  }

  // Phase 2: <Dial> finished -> hang up if answered or caller hung up, otherwise record voicemail.
  const dialStatus = typeof event.DialCallStatus === 'string' ? event.DialCallStatus.trim().toLowerCase() : '';
  const callStatus = typeof event.CallStatus === 'string' ? event.CallStatus.trim().toLowerCase() : '';
  if (step === 'dialed' || dialStatus) {
    if (
      dialStatus === 'completed' ||
      dialStatus === 'answered' ||
      dialStatus === 'canceled' ||
      callStatus === 'completed' ||
      callStatus === 'canceled'
    ) {
      return xmlResponse(TWIML_OK);
    }

    const twiml =
      '<?xml version="1.0" encoding="UTF-8"?>\n' +
      '<Response>\n' +
      `  <Say voice="Polly.Emma-Neural" language="en-GB">${VOICEMAIL_GREETING}</Say>\n` +
      '  <Record action="/inbound?step=recorded" timeout="10" maxLength="120" finishOnKey="*" transcribe="false" recordingStatusCallback="/voicemail" recordingStatusCallbackEvent="completed" />\n' +
      '</Response>';
    return xmlResponse(twiml);
  }

  // Legacy/unstepped fallback: if <Record> posted without ?step=recorded, say goodbye instead of re-dialing.
  if (event.RecordingUrl || event.RecordingSid) {
    return xmlResponse(TWIML_GOODBYE);
  }

  // Phase 1: Initial inbound call -> ring SIP endpoint for 20 seconds.
  const dialTwiml =
    '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<Response>\n' +
    '  <Dial timeout="20" action="/inbound?step=dialed">\n' +
    `    <Sip>${escapeXml(sipUri)}</Sip>\n` +
    '  </Dial>\n' +
    '</Response>';
  return xmlResponse(dialTwiml);
}

export async function handleVoicemailWebhook(request, env, deps = {}) {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const sleepImpl = deps.sleepImpl ?? sleep;
  const nowImpl = deps.nowImpl ?? Date.now;
  const overallDeadlineMs = nowImpl() + (deps.deadlineBudgetMs ?? OVERALL_DEADLINE_MS);

  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', {
      status: 405,
      headers: { Allow: 'POST' },
    });
  }

  const accountSid = typeof env?.TWILIO_ACCOUNT_SID === 'string' ? env.TWILIO_ACCOUNT_SID.trim() : '';
  const authToken = typeof env?.TWILIO_AUTH_TOKEN === 'string' ? env.TWILIO_AUTH_TOKEN.trim() : '';
  const mailFrom = typeof env?.MAIL_FROM === 'string' ? env.MAIL_FROM.trim() : '';
  const mailTo = typeof env?.MAIL_TO === 'string' ? env.MAIL_TO.trim() : '';

  const missing = [];
  if (!env?.EMAIL || typeof env.EMAIL.send !== 'function') missing.push('EMAIL');
  if (!ACCOUNT_SID_RE.test(accountSid)) missing.push('TWILIO_ACCOUNT_SID');
  if (!authToken) missing.push('TWILIO_AUTH_TOKEN');
  if (!isValidEmailConfig(mailFrom)) missing.push('MAIL_FROM');
  if (!isValidEmailConfig(mailTo)) missing.push('MAIL_TO');
  if (missing.length > 0) {
    console.error(`Missing or invalid Worker bindings/secrets: ${missing.join(', ')}`);
    return new Response('Server misconfigured', { status: 500 });
  }

  const authResult = await parseAuthenticatedTwilioPost(request, { accountSid, authToken });
  if (authResult.error) {
    return authResult.error;
  }
  const { event } = authResult;

  // Optional fallback: honor From/To in signed query string if manually configured on a custom callback URL.
  try {
    const reqUrl = new URL(request.url);
    if (!event.From && reqUrl.searchParams.get('From')) {
      event.From = reqUrl.searchParams.get('From');
    }
    if (!event.To && reqUrl.searchParams.get('To')) {
      event.To = reqUrl.searchParams.get('To');
    }
  } catch {
    // Already validated during signature verification.
  }

  // When triggered via recordingStatusCallback, ignore intermediate or empty statuses.
  const recordingStatus = typeof event.RecordingStatus === 'string' ? event.RecordingStatus.trim().toLowerCase() : '';
  if (recordingStatus && recordingStatus !== 'completed') {
    console.log(`Ignoring recordingStatusCallback with status=${sanitizeHeaderValue(recordingStatus, 32)}`);
    return xmlResponse(TWIML_NOOP);
  }

  let validatedUrl = null;
  let downloadPromise = Promise.resolve(null);
  if (event.RecordingUrl) {
    validatedUrl = parseValidatedRecordingUrl(event.RecordingUrl, accountSid);
    if (!validatedUrl) {
      console.error('Rejected unexpected RecordingUrl outside configured Twilio account');
      downloadPromise = Promise.resolve({ ok: false, reason: 'Rejected untrusted RecordingUrl' });
    } else {
      downloadPromise = downloadRecording(validatedUrl, {
        accountSid,
        authToken,
        fetchImpl,
        sleepImpl,
        nowImpl,
        deadlineMs: overallDeadlineMs,
      });
    }
  }

  const needsCallEnrichment = (!event.From || !event.To) && event.CallSid;
  const enrichPromise = needsCallEnrichment
    ? enrichCallParties(event.CallSid, validatedUrl?.hostname || 'api.twilio.com', {
        accountSid,
        authToken,
        fetchImpl,
        nowImpl,
        deadlineMs: overallDeadlineMs,
      })
    : Promise.resolve({});

  const [downloadResult, enriched] = await Promise.all([downloadPromise, enrichPromise]);
  if (validatedUrl && downloadResult && !downloadResult.ok) {
    console.error(`Failed to download voicemail MP3: ${downloadResult.reason}`);
  }
  if (!event.From && enriched.from) event.From = enriched.from;
  if (!event.To && enriched.to) event.To = enriched.to;

  const recordingSidFromUrl = validatedUrl
    ? validatedUrl.pathname.split('/').pop().replace(/\.mp3$/i, '')
    : '';
  const recordingSid =
    (typeof event.RecordingSid === 'string' && RECORDING_SID_RE.test(event.RecordingSid) && event.RecordingSid) ||
    recordingSidFromUrl;

  const emailMessage = buildEmailMessage({
    mailFrom,
    mailTo,
    event,
    recordingSid,
    downloadResult,
  });

  try {
    await env.EMAIL.send(emailMessage);
  } catch (err) {
    console.error(`Cloudflare Email Sending failed: ${sanitizeErrorMessage(err)}`);
    if (emailMessage.attachments) {
      const fallbackMessage = buildEmailMessage({
        mailFrom,
        mailTo,
        event,
        recordingSid,
        downloadResult: {
          ok: false,
          reason: 'Email delivery with MP3 attachment failed; sent text notification instead.',
        },
      });
      try {
        await env.EMAIL.send(fallbackMessage);
      } catch (fallbackErr) {
        console.error(`Cloudflare Email Sending fallback failed: ${sanitizeErrorMessage(fallbackErr)}`);
        return new Response('Failed to send email', { status: 502 });
      }
    } else {
      return new Response('Failed to send email', { status: 502 });
    }
  }

  // Returning TwiML XML satisfies <Record action> synchronously and is also accepted (200 OK)
  // by asynchronous callbacks (recordingStatusCallback, transcribeCallback, Studio).
  return xmlResponse(recordingStatus || event.TranscriptionSid ? TWIML_NOOP : TWIML_OK);
}

export async function routeRequest(request, env, deps = {}) {
  const pathname = new URL(request.url).pathname.replace(/\/+$/, '') || '/';
  if (pathname === '/inbound') {
    return handleInboundCall(request, env);
  }
  if (pathname === '/' || pathname === '/voicemail') {
    return handleVoicemailWebhook(request, env, deps);
  }
  return new Response('Not Found', { status: 404 });
}

export default {
  async fetch(request, env) {
    return routeRequest(request, env);
  },
};
