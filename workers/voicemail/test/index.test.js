import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  downloadRecording,
  handleInboundCall,
  handleVoicemailWebhook,
  MAX_WEBHOOK_BODY_BYTES,
  parseValidatedRecordingUrl,
  routeRequest,
  sanitizeErrorMessage,
  sanitizeHeaderValue,
  validateTwilioSignature,
} from '../src/index.js';

const ACCOUNT_SID = 'AC11111111111111111111111111111111';
const AUTH_TOKEN = 'test-twilio-auth-token-secret';
const SIP_URI = 'sip:user@example.sip.twilio.com';
const CALL_SID = 'CA22222222222222222222222222222222';
const RECORDING_SID = 'RE33333333333333333333333333333333';
const INBOUND_URL = 'https://voicemail-worker.example.workers.dev/inbound';
const WEBHOOK_URL = 'https://voicemail-worker.example.workers.dev/voicemail';
const RECORDING_URL = `https://api.twilio.com/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}`;
const SAMPLE_MP3 = new Uint8Array([0x49, 0x44, 0x33, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

function signFormRequest(url, paramsObjOrEntries, authToken = AUTH_TOKEN) {
  const entries = Array.isArray(paramsObjOrEntries)
    ? paramsObjOrEntries
    : Object.entries(paramsObjOrEntries);
  const grouped = new Map();
  for (const [k, v] of entries) {
    if (!grouped.has(k)) grouped.set(k, new Set());
    grouped.get(k).add(String(v));
  }
  let data = url;
  for (const key of [...grouped.keys()].sort()) {
    for (const val of [...grouped.get(key)].sort()) {
      data += key + val;
    }
  }
  return crypto.createHmac('sha1', authToken).update(data, 'utf8').digest('base64');
}

function makeSignedFormRequest(paramsObj, { url = WEBHOOK_URL, authToken = AUTH_TOKEN, signature } = {}) {
  const form = new URLSearchParams(paramsObj);
  const sig = signature ?? signFormRequest(url, paramsObj, authToken);
  return new Request(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
      'X-Twilio-Signature': sig,
    },
    body: form.toString(),
  });
}

function makeSignedJsonRequest(bodyText, { url = WEBHOOK_URL, authToken = AUTH_TOKEN, includeBodySha = true } = {}) {
  const bodySha = crypto.createHash('sha256').update(bodyText, 'utf8').digest('hex');
  const fullUrl = includeBodySha ? `${url}?bodySHA256=${bodySha}` : url;
  const sig = crypto.createHmac('sha1', authToken).update(fullUrl, 'utf8').digest('base64');
  return new Request(fullUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Twilio-Signature': sig,
    },
    body: bodyText,
  });
}

function makeMockEnv(overrides = {}) {
  const sent = [];
  return {
    sent,
    env: {
      TWILIO_ACCOUNT_SID: ACCOUNT_SID,
      TWILIO_AUTH_TOKEN: AUTH_TOKEN,
      TWILIO_SIP_URI: SIP_URI,
      MAIL_FROM: 'voicemail@example.com',
      MAIL_TO: 'owner@example.com',
      EMAIL: {
        async send(msg) {
          sent.push(msg);
          return { messageId: 'msg-test-123' };
        },
      },
      ...overrides,
    },
  };
}

function makeChunkedResponse(chunks, status = 200) {
  const stream = new ReadableStream({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
  return new Response(stream, { status });
}

const noSleep = async () => {};

test('validateTwilioSignature matches official Twilio form HMAC-SHA1 algorithm and duplicate keys', async () => {
  const url = 'https://mycompany.com/myapp.php?foo=1&bar=2';
  const authToken = '12345';
  const params = new URLSearchParams({
    CallSid: 'CA1234567890ABCDE',
    Caller: '+14158675309',
    Digits: '1234',
    From: '+14158675309',
    To: '+18005551212',
  });
  const officialSig = 'RSOYDt4T1cUTdK1PDd93/VVr8B8=';

  assert.equal(
    await validateTwilioSignature({ url, authToken, signature: officialSig, formParams: params }),
    true,
  );
  assert.equal(
    await validateTwilioSignature({ url, authToken, signature: 'bad-signature', formParams: params }),
    false,
  );
  assert.equal(
    await validateTwilioSignature({ url, authToken, signature: '!!!not-base64!!!', formParams: params }),
    false,
  );

  // Repeated keys: identical values deduplicated and distinct values sorted
  const dupEntries = [
    ['Tag', 'b'],
    ['Tag', 'a'],
    ['Tag', 'b'],
    ['From', '+447700900123'],
  ];
  const dupParams = new URLSearchParams(dupEntries);
  const dupSig = signFormRequest(WEBHOOK_URL, dupEntries, AUTH_TOKEN);
  assert.equal(
    await validateTwilioSignature({ url: WEBHOOK_URL, authToken: AUTH_TOKEN, signature: dupSig, formParams: dupParams }),
    true,
  );

  // Standard HTTPS :443 port interoperability in BOTH directions (no-port <-> :443)
  const queryUrl = `${INBOUND_URL}?step=dialed`;
  const portSignedUrl = 'https://voicemail-worker.example.workers.dev:443/inbound?step=dialed';
  const portSig = signFormRequest(portSignedUrl, { DialCallStatus: 'no-answer' }, AUTH_TOKEN);
  assert.equal(
    await validateTwilioSignature({
      url: queryUrl,
      authToken: AUTH_TOKEN,
      signature: portSig,
      formParams: new URLSearchParams({ DialCallStatus: 'no-answer' }),
    }),
    true,
  );
  const cleanSig = signFormRequest(queryUrl, { DialCallStatus: 'no-answer' }, AUTH_TOKEN);
  assert.equal(
    await validateTwilioSignature({
      url: portSignedUrl,
      authToken: AUTH_TOKEN,
      signature: cleanSig,
      formParams: new URLSearchParams({ DialCallStatus: 'no-answer' }),
    }),
    true,
  );
});

test('validateTwilioSignature supports JSON POST with bodySHA256 and rejects tampered body', async () => {
  const rawBody = JSON.stringify({ From: '+447700900123', RecordingUrl: RECORDING_URL });
  const bodySha = crypto.createHash('sha256').update(rawBody, 'utf8').digest('hex');
  const url = `${WEBHOOK_URL}?bodySHA256=${bodySha}`;
  const signature = crypto.createHmac('sha1', AUTH_TOKEN).update(url, 'utf8').digest('base64');

  assert.equal(
    await validateTwilioSignature({ url, authToken: AUTH_TOKEN, signature, rawBody }),
    true,
  );
  assert.equal(
    await validateTwilioSignature({ url, authToken: AUTH_TOKEN, signature, rawBody: rawBody + ' ' }),
    false,
  );
  assert.equal(
    await validateTwilioSignature({ url: WEBHOOK_URL, authToken: AUTH_TOKEN, signature, rawBody }),
    false,
  );
});

test('parseValidatedRecordingUrl allows canonical & regional Twilio URLs and blocks SSRF', () => {
  const normalized = parseValidatedRecordingUrl(RECORDING_URL, ACCOUNT_SID);
  assert.equal(normalized?.toString(), `${RECORDING_URL}.mp3`);

  const wavNormalized = parseValidatedRecordingUrl(`${RECORDING_URL}.wav`, ACCOUNT_SID);
  assert.equal(wavNormalized?.toString(), `${RECORDING_URL}.mp3`);

  const regional = parseValidatedRecordingUrl(
    `https://api.ie1.twilio.com/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}.mp3`,
    ACCOUNT_SID,
  );
  assert.equal(regional?.hostname, 'api.ie1.twilio.com');

  const regionalEdge = parseValidatedRecordingUrl(
    `https://api.dublin.ie1.twilio.com/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}`,
    ACCOUNT_SID,
  );
  assert.equal(regionalEdge?.hostname, 'api.dublin.ie1.twilio.com');
  assert.equal(regionalEdge?.pathname.endsWith('.mp3'), true);

  const blocked = [
    `http://api.twilio.com/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}`,
    `https://evil.example/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}`,
    `https://api.twilio.com.evil.example/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}`,
    `https://api.a.b.c.twilio.com/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}`,
    `https://api.-bad.twilio.com/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}`,
    `https://user:pass@api.twilio.com/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}`,
    `https://api.twilio.com:8443/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}`,
    `https://api.twilio.com/2010-04-01/Accounts/AC99999999999999999999999999999999/Recordings/${RECORDING_SID}`,
    `https://api.twilio.com/2010-04-01/Accounts/${ACCOUNT_SID}/Recordings/${RECORDING_SID}?foo=bar`,
    `https://api.twilio.com/2010-04-01/Accounts/${ACCOUNT_SID}/Calls/${CALL_SID}`,
  ];
  for (const candidate of blocked) {
    assert.equal(parseValidatedRecordingUrl(candidate, ACCOUNT_SID), null, `expected reject: ${candidate}`);
  }
});

test('downloadRecording strips Authorization header on redirect and retries transient 404', async () => {
  const calls = [];
  let attempt = 0;

  const fetchImpl = async (url, init) => {
    calls.push({ url, auth: init?.headers?.Authorization ?? null });
    if (url.startsWith('https://api.twilio.com/')) {
      attempt++;
      if (attempt === 1) {
        return new Response('Not ready yet', { status: 404 });
      }
      return new Response(null, {
        status: 302,
        headers: { Location: 'https://media.twiliocdn.com/signed-bucket/voicemail.mp3?sig=abc' },
      });
    }
    return new Response(SAMPLE_MP3, {
      status: 200,
      headers: { 'Content-Type': 'audio/mpeg', 'Content-Length': String(SAMPLE_MP3.byteLength) },
    });
  };

  const url = parseValidatedRecordingUrl(RECORDING_URL, ACCOUNT_SID);
  const result = await downloadRecording(url, {
    accountSid: ACCOUNT_SID,
    authToken: AUTH_TOKEN,
    fetchImpl,
    sleepImpl: noSleep,
    retryDelaysMs: [1, 1],
  });

  assert.equal(result.ok, true);
  assert.equal(result.byteLength, SAMPLE_MP3.byteLength);
  assert.equal(calls.length, 3);
  assert.match(calls[0].auth, /^Basic /);
  assert.match(calls[1].auth, /^Basic /);
  assert.equal(calls[2].url, 'https://media.twiliocdn.com/signed-bucket/voicemail.mp3?sig=abc');
  assert.equal(calls[2].auth, null, 'must never forward Twilio Basic Auth to redirect target');
});

test('downloadRecording enforces streaming byte limit, 0-byte rejection, unsafe redirects, non-retryable 403, and deadline', async () => {
  const url = parseValidatedRecordingUrl(RECORDING_URL, ACCOUNT_SID);

  // Content-Length 1 byte over limit rounds up so error never prints "15.0 MiB; limit is 15.0 MiB"
  const overHeader = await downloadRecording(url, {
    accountSid: ACCOUNT_SID,
    authToken: AUTH_TOKEN,
    fetchImpl: async () =>
      new Response(SAMPLE_MP3, {
        status: 200,
        headers: { 'Content-Length': String(15 * 1024 * 1024 + 1) },
      }),
    sleepImpl: noSleep,
    maxBytes: 15 * 1024 * 1024,
  });
  assert.equal(overHeader.ok, false);
  assert.match(overHeader.reason, /15\.1 MiB; limit is 15\.0 MiB/);

  // Chunked stream without Content-Length exceeding maxBytes
  const chunkedOver = await downloadRecording(url, {
    accountSid: ACCOUNT_SID,
    authToken: AUTH_TOKEN,
    fetchImpl: async () => makeChunkedResponse([new Uint8Array(600), new Uint8Array(600)]),
    sleepImpl: noSleep,
    maxBytes: 1000,
  });
  assert.equal(chunkedOver.ok, false);
  assert.match(chunkedOver.reason, /too large/i);

  // Empty 0-byte response
  const emptyRes = await downloadRecording(url, {
    accountSid: ACCOUNT_SID,
    authToken: AUTH_TOKEN,
    fetchImpl: async () => new Response(new Uint8Array(0), { status: 200 }),
    sleepImpl: noSleep,
  });
  assert.equal(emptyRes.ok, false);
  assert.match(emptyRes.reason, /empty/i);

  // Unsafe redirects (http, embedded creds, port, IP literal, missing Location, malformed, too many)
  const badLocations = [
    'http://media.twiliocdn.com/file.mp3',
    'https://user:pass@media.twiliocdn.com/file.mp3',
    'https://media.twiliocdn.com:8443/file.mp3',
    'https://127.0.0.1/file.mp3',
    'https://[::1]/file.mp3',
    'https://localhost/file.mp3',
    'https://localhost./file.mp3',
    'https://metadata/file.mp3',
    'https://svc.internal/file.mp3',
    'http://[::invalid',
  ];
  for (const loc of badLocations) {
    let calls = 0;
    const res = await downloadRecording(url, {
      accountSid: ACCOUNT_SID,
      authToken: AUTH_TOKEN,
      fetchImpl: async () => {
        calls++;
        return new Response(null, { status: 302, headers: { Location: loc } });
      },
      sleepImpl: noSleep,
    });
    assert.equal(res.ok, false, `expected reject for Location=${loc}`);
    assert.equal(calls, 1, `bad redirect ${loc} should fail fast without retry`);
  }

  const missingLoc = await downloadRecording(url, {
    accountSid: ACCOUNT_SID,
    authToken: AUTH_TOKEN,
    fetchImpl: async () => new Response(null, { status: 302 }),
    sleepImpl: noSleep,
  });
  assert.equal(missingLoc.ok, false);
  assert.match(missingLoc.reason, /missing Location/i);

  const tooManyRedirects = await downloadRecording(url, {
    accountSid: ACCOUNT_SID,
    authToken: AUTH_TOKEN,
    fetchImpl: async () =>
      new Response(null, { status: 302, headers: { Location: 'https://media.twiliocdn.com/loop.mp3' } }),
    sleepImpl: noSleep,
  });
  assert.equal(tooManyRedirects.ok, false);
  assert.match(tooManyRedirects.reason, /Too many redirects/i);

  // Non-retryable 403 fails immediately without sleeping
  let authErrCalls = 0;
  const nonRetryable = await downloadRecording(url, {
    accountSid: ACCOUNT_SID,
    authToken: AUTH_TOKEN,
    fetchImpl: async () => {
      authErrCalls++;
      return new Response('Denied', { status: 403 });
    },
    sleepImpl: noSleep,
  });
  assert.equal(nonRetryable.ok, false);
  assert.equal(authErrCalls, 1);

  // Network error redacts any signed URL from error reason
  const netErr = await downloadRecording(url, {
    accountSid: ACCOUNT_SID,
    authToken: AUTH_TOKEN,
    fetchImpl: async () => {
      throw new Error('fetch failed for https://s3.amazonaws.com/bucket/a.mp3?X-Amz-Signature=secret123');
    },
    sleepImpl: noSleep,
    retryDelaysMs: [],
  });
  assert.equal(netErr.ok, false);
  assert.doesNotMatch(netErr.reason, /secret123/);
  assert.match(netErr.reason, /\[redacted-url\]/);

  // Overall deadline budget prevents sleeping past Twilio timeout
  let now = 1_000;
  let attempts = 0;
  const deadlineHit = await downloadRecording(url, {
    accountSid: ACCOUNT_SID,
    authToken: AUTH_TOKEN,
    fetchImpl: async () => {
      attempts++;
      now += 9_500;
      return new Response('Not ready', { status: 404 });
    },
    sleepImpl: noSleep,
    nowImpl: () => now,
    deadlineMs: 11_000,
    retryDelaysMs: [1_500, 2_000],
  });
  assert.equal(deadlineHit.ok, false);
  assert.equal(attempts, 1, 'should stop retrying when deadline cannot accommodate sleep + attempt');
});

test('/inbound uses explicit signed ?step= state machine and avoids re-dial loops or leaking numbers in callback URL', async () => {
  const { env } = makeMockEnv();

  // Phase 1: initial inbound call -> dial SIP with ?step=dialed
  const req1 = makeSignedFormRequest(
    {
      AccountSid: ACCOUNT_SID,
      CallSid: CALL_SID,
      CallStatus: 'ringing',
      From: '+447700900123',
      To: '+442079460001',
    },
    { url: INBOUND_URL },
  );
  const res1 = await routeRequest(req1, env);
  assert.equal(res1.status, 200);
  const xml1 = await res1.text();
  assert.match(xml1, /<Dial timeout="20" action="\/inbound\?step=dialed">/);
  assert.match(xml1, new RegExp(`<Sip>${SIP_URI}</Sip>`));

  // Phase 2a: answered or caller canceled -> hang up without voicemail
  for (const status of ['completed', 'answered', 'canceled']) {
    const req2a = makeSignedFormRequest(
      {
        AccountSid: ACCOUNT_SID,
        CallSid: CALL_SID,
        DialCallStatus: status,
        From: '+447700900123',
        To: '+442079460001',
      },
      { url: `${INBOUND_URL}?step=dialed` },
    );
    const res2a = await routeRequest(req2a, env);
    assert.equal(res2a.status, 200);
    assert.equal(await res2a.text(), '<?xml version="1.0" encoding="UTF-8"?><Response><Hangup/></Response>');
  }

  // Phase 2a (parent call already terminal) -> hang up
  const req2Terminal = makeSignedFormRequest(
    {
      AccountSid: ACCOUNT_SID,
      CallSid: CALL_SID,
      CallStatus: 'completed',
      DialCallStatus: 'no-answer',
    },
    { url: `${INBOUND_URL}?step=dialed` },
  );
  assert.equal(
    await (await routeRequest(req2Terminal, env)).text(),
    '<?xml version="1.0" encoding="UTF-8"?><Response><Hangup/></Response>',
  );

  // Phase 2b: no-answer / busy / failed -> greeting + <Record> with ?step=recorded and NO phone numbers in URL
  for (const status of ['no-answer', 'busy', 'failed']) {
    const req2b = makeSignedFormRequest(
      {
        AccountSid: ACCOUNT_SID,
        CallSid: CALL_SID,
        CallStatus: 'in-progress',
        DialCallStatus: status,
        From: '+447700900123',
        To: '+442079460001',
      },
      { url: `${INBOUND_URL}?step=dialed` },
    );
    const res2b = await routeRequest(req2b, env);
    assert.equal(res2b.status, 200);
    const xml2b = await res2b.text();
    assert.match(xml2b, /voice="Polly\.Emma-Neural" language="en-GB"/);
    assert.match(xml2b, /action="\/inbound\?step=recorded"/);
    assert.match(xml2b, /transcribe="false"/);
    assert.match(xml2b, /recordingStatusCallback="\/voicemail"/);
    assert.doesNotMatch(xml2b, /447700900123|442079460001/, 'phone numbers must not be embedded in callback URL');
  }

  // Phase 2b with RecordingSid present (e.g. account-level <Dial> recording) still takes ?step=dialed precedence
  const req2DialRec = makeSignedFormRequest(
    {
      AccountSid: ACCOUNT_SID,
      CallSid: CALL_SID,
      CallStatus: 'in-progress',
      DialCallStatus: 'no-answer',
      RecordingSid: RECORDING_SID,
    },
    { url: `${INBOUND_URL}?step=dialed` },
  );
  const xml2DialRec = await (await routeRequest(req2DialRec, env)).text();
  assert.match(xml2DialRec, /<Record action="\/inbound\?step=recorded"/);

  // Phase 3: ?step=recorded with NO RecordingSid/RecordingUrl (silence timeout / immediate *) -> goodbye, NEVER re-dials
  const req3Empty = makeSignedFormRequest(
    {
      AccountSid: ACCOUNT_SID,
      CallSid: CALL_SID,
      Digits: '*',
    },
    { url: `${INBOUND_URL}?step=recorded` },
  );
  const res3Empty = await routeRequest(req3Empty, env);
  assert.equal(res3Empty.status, 200);
  const xml3Empty = await res3Empty.text();
  assert.match(xml3Empty, /Thank you\. Goodbye\./);
  assert.match(xml3Empty, /<Hangup \/>/);
  assert.doesNotMatch(xml3Empty, /<Dial/);
});

test('/inbound escapes XML in TWILIO_SIP_URI, rejects missing AccountSid, bad signature, and bad config', async () => {
  const { env } = makeMockEnv({ TWILIO_SIP_URI: 'sip:user@example.sip.twilio.com?a=1&b=2' });
  const reqOk = makeSignedFormRequest({ AccountSid: ACCOUNT_SID, CallSid: CALL_SID }, { url: `${INBOUND_URL}/` });
  const resOk = await routeRequest(reqOk, env);
  assert.equal(resOk.status, 200);
  assert.match(await resOk.text(), /<Sip>sip:user@example\.sip\.twilio\.com\?a=1&amp;b=2<\/Sip>/);

  const missingAcct = makeSignedFormRequest({ CallSid: CALL_SID }, { url: INBOUND_URL });
  assert.equal((await handleInboundCall(missingAcct, env)).status, 403);

  const badSig = makeSignedFormRequest({ AccountSid: ACCOUNT_SID }, { url: INBOUND_URL, signature: 'wrong' });
  assert.equal((await handleInboundCall(badSig, env)).status, 403);

  const missingSipEnv = makeMockEnv({ TWILIO_SIP_URI: '' }).env;
  assert.equal((await handleInboundCall(reqOk, missingSipEnv)).status, 500);

  const badSidEnv = makeMockEnv({ TWILIO_ACCOUNT_SID: 'not-a-sid' }).env;
  assert.equal((await handleInboundCall(reqOk, badSidEnv)).status, 500);
});

test('parseAuthenticatedTwilioPost fails fast on missing signature, unsupported media type, and oversized body', async () => {
  const { env } = makeMockEnv();

  // Missing signature returns 403 before reading body
  const noSigRes = await handleVoicemailWebhook(
    new Request(WEBHOOK_URL, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'x' }),
    env,
  );
  assert.equal(noSigRes.status, 403);

  // Unsupported Content-Type (including prefix trick like application/json-evil) returns 415
  const badTypeRes = await handleVoicemailWebhook(
    new Request(WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json-evil', 'X-Twilio-Signature': 'abc' },
      body: '{}',
    }),
    env,
  );
  assert.equal(badTypeRes.status, 415);

  // Oversized body with explicit Content-Length fast-rejects without reading stream -> 413
  let streamPulled = false;
  let streamCanceled = false;
  const unreadStream = new ReadableStream({
    pull() {
      streamPulled = true;
    },
    cancel() {
      streamCanceled = true;
    },
  });
  const bigRes = await handleVoicemailWebhook(
    new Request(WEBHOOK_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': String(MAX_WEBHOOK_BODY_BYTES + 10),
        'X-Twilio-Signature': 'abc',
      },
      body: unreadStream,
      duplex: 'half',
    }),
    env,
  );
  assert.equal(bigRes.status, 413);
  assert.equal(streamCanceled, true, 'should cancel body stream on Content-Length fast-reject');
  assert.equal(streamPulled, false, 'should not read body stream when Content-Length exceeds limit');

  const chunkedBigStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(MAX_WEBHOOK_BODY_BYTES));
      controller.enqueue(new Uint8Array(16));
      controller.close();
    },
  });
  const chunkedBigRes = await handleVoicemailWebhook(
    new Request(WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Twilio-Signature': 'abc' },
      body: chunkedBigStream,
      duplex: 'half',
    }),
    env,
  );
  assert.equal(chunkedBigRes.status, 413);
});

test('/voicemail supports JSON POST + bodySHA256, rejects malformed/array JSON, and routes / and trailing slashes', async () => {
  const { env, sent } = makeMockEnv();

  const jsonBody = JSON.stringify({
    AccountSid: ACCOUNT_SID,
    From: '+447700900123\r\nBcc: evil@example.com',
    To: '+442079460001',
    RecordingUrl: RECORDING_URL,
  });
  const jsonReq = makeSignedJsonRequest(jsonBody, { url: 'https://voicemail-worker.example.workers.dev/' });
  const res = await routeRequest(jsonReq, env, {
    fetchImpl: async () => new Response(SAMPLE_MP3, { status: 200 }),
    sleepImpl: noSleep,
  });
  assert.equal(res.status, 200);
  assert.equal(sent.length, 1);
  assert.doesNotMatch(sent[0].subject, /[\r\n]/);

  const malformedReq = makeSignedJsonRequest('{not-json');
  assert.equal((await handleVoicemailWebhook(malformedReq, env)).status, 400);

  const arrayReq = makeSignedJsonRequest('[]');
  assert.equal((await handleVoicemailWebhook(arrayReq, env)).status, 400);
});

test('/voicemail reads From/To from signed query string without extra Twilio Call API lookup', async () => {
  const { env, sent } = makeMockEnv();
  const callbackUrl = `${WEBHOOK_URL}/?From=%2B447700900123&To=%2B442079460001`;
  const req = makeSignedFormRequest(
    {
      AccountSid: ACCOUNT_SID,
      CallSid: CALL_SID,
      RecordingSid: RECORDING_SID,
      RecordingStatus: 'completed',
      RecordingDuration: '21',
      RecordingUrl: RECORDING_URL,
    },
    { url: callbackUrl },
  );

  const fetchedUrls = [];
  const fetchImpl = async (url) => {
    fetchedUrls.push(url);
    return new Response(SAMPLE_MP3, { status: 200 });
  };

  const res = await routeRequest(req, env, { fetchImpl, sleepImpl: noSleep });
  assert.equal(res.status, 200);
  assert.equal(fetchedUrls.length, 1, 'should only fetch MP3, not Calls REST API');
  assert.equal(sent.length, 1);
  assert.equal(sent[0].subject, 'Voicemail from +447700900123');
  assert.match(sent[0].text, /To: \+442079460001/);
  assert.match(sent[0].text, /Duration: 21s/);
  assert.equal(sent[0].attachments.length, 1);
});

test('transcribeCallback handles completed & failed transcription statuses', async () => {
  const { env, sent } = makeMockEnv();
  const req = makeSignedFormRequest({
    AccountSid: ACCOUNT_SID,
    CallSid: CALL_SID,
    From: '+447700900123',
    To: '+442079460999',
    FromCity: 'London',
    FromCountry: 'GB',
    RecordingSid: RECORDING_SID,
    RecordingUrl: RECORDING_URL,
    RecordingDuration: '42',
    TranscriptionSid: 'TR44444444444444444444444444444444',
    TranscriptionStatus: 'completed',
    TranscriptionText: 'Hi Dean, please call me back about Tuesday.',
  });

  const fetchImpl = async () => new Response(SAMPLE_MP3, { status: 200 });
  const res = await handleVoicemailWebhook(req, env, { fetchImpl, sleepImpl: noSleep });

  assert.equal(res.status, 200);
  assert.equal(await res.text(), '<?xml version="1.0" encoding="UTF-8"?><Response/>');
  assert.equal(sent.length, 1);
  assert.match(sent[0].text, /From: \+447700900123 \(London, GB\)/);
  assert.match(sent[0].text, /Hi Dean, please call me back about Tuesday\./);
  assert.equal(sent[0].attachments.length, 1);

  const failedReq = makeSignedFormRequest({
    AccountSid: ACCOUNT_SID,
    CallSid: CALL_SID,
    From: '+447700900123',
    To: '+442079460999',
    RecordingSid: RECORDING_SID,
    RecordingUrl: RECORDING_URL,
    TranscriptionSid: 'TR55555555555555555555555555555555',
    TranscriptionStatus: 'failed',
  });
  const res2 = await handleVoicemailWebhook(failedReq, env, { fetchImpl, sleepImpl: noSleep });
  assert.equal(res2.status, 200);
  assert.equal(sent.length, 2);
  assert.match(sent[1].text, /Twilio transcription failed/);
});

test('recordingStatusCallback ignores in-progress/absent and enriches missing From/To on completed', async () => {
  const { env, sent } = makeMockEnv();

  for (const status of ['in-progress', 'absent']) {
    const req = makeSignedFormRequest({
      AccountSid: ACCOUNT_SID,
      CallSid: CALL_SID,
      RecordingSid: RECORDING_SID,
      RecordingStatus: status,
    });
    const res = await handleVoicemailWebhook(req, env, { sleepImpl: noSleep });
    assert.equal(res.status, 200);
  }
  assert.equal(sent.length, 0);

  const completedReq = makeSignedFormRequest({
    AccountSid: ACCOUNT_SID,
    CallSid: CALL_SID,
    RecordingSid: RECORDING_SID,
    RecordingStatus: 'completed',
    RecordingDuration: '17',
    RecordingUrl: RECORDING_URL,
  });

  let callLookupRedirectMode = null;
  const fetchImpl = async (url, init) => {
    if (url.endsWith('.mp3')) {
      return new Response(SAMPLE_MP3, { status: 200 });
    }
    if (url.endsWith(`/Calls/${CALL_SID}.json`)) {
      callLookupRedirectMode = init?.redirect;
      return new Response(JSON.stringify({ from: '+14155550199', to: '+14155550100' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response('Not found', { status: 404 });
  };

  const res2 = await handleVoicemailWebhook(completedReq, env, { fetchImpl, sleepImpl: noSleep });
  assert.equal(res2.status, 200);
  assert.equal(callLookupRedirectMode, 'manual', 'must use redirect:manual for Cloudflare Workers compatibility');
  assert.equal(sent.length, 1);
  assert.equal(sent[0].subject, 'Voicemail from +14155550199');
  assert.match(sent[0].text, /To: \+14155550100/);
  assert.equal(sent[0].attachments.length, 1);

  // Concurrent Promise.all preserves caller ID even when MP3 download exhausts retries/deadline
  const { env: envTimeout, sent: sentTimeout } = makeMockEnv();
  let now = 1_000;
  const timeoutFetch = async (url) => {
    if (url.endsWith('.mp3')) {
      now += 10_500;
      return new Response('Still processing', { status: 404 });
    }
    if (url.endsWith(`/Calls/${CALL_SID}.json`)) {
      return new Response(JSON.stringify({ from: '+447700900456', to: '+442079460001' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response('Not found', { status: 404 });
  };
  const timeoutReq = makeSignedFormRequest({
    AccountSid: ACCOUNT_SID,
    CallSid: CALL_SID,
    RecordingSid: RECORDING_SID,
    RecordingStatus: 'completed',
    RecordingUrl: RECORDING_URL,
  });
  const resTimeout = await handleVoicemailWebhook(timeoutReq, envTimeout, {
    fetchImpl: timeoutFetch,
    sleepImpl: noSleep,
    nowImpl: () => now,
  });
  assert.equal(resTimeout.status, 200);
  assert.equal(sentTimeout.length, 1);
  assert.equal(sentTimeout[0].subject, 'Voicemail from +447700900456');
  assert.match(sentTimeout[0].text, /To: \+442079460001/);
  assert.equal(sentTimeout[0].attachments, undefined);

  // enrichCallParties rejects 302 redirects and handles null JSON cleanly
  const { env: envRedir, sent: sentRedir } = makeMockEnv();
  const redirReq = makeSignedFormRequest({
    AccountSid: ACCOUNT_SID,
    CallSid: CALL_SID,
    RecordingSid: RECORDING_SID,
    RecordingStatus: 'completed',
    RecordingUrl: RECORDING_URL,
  });
  const resRedir = await handleVoicemailWebhook(redirReq, envRedir, {
    fetchImpl: async (url) => {
      if (url.endsWith('.mp3')) return new Response(SAMPLE_MP3, { status: 200 });
      return new Response(null, { status: 302, headers: { Location: 'https://evil.example/' } });
    },
    sleepImpl: noSleep,
  });
  assert.equal(resRedir.status, 200);
  assert.equal(sentRedir[0].subject, 'Voicemail from Unknown Number');
});

test('falls back to text-only alert on untrusted RecordingUrl, download failure, or attachment send failure; returns 502 if both sends fail', async () => {
  // 1. Untrusted RecordingUrl sends honest fallback alert without hitting fetch
  let fetchCalled = false;
  const { env: env1, sent: sent1 } = makeMockEnv();
  const ssrfReq = makeSignedFormRequest({
    AccountSid: ACCOUNT_SID,
    From: '+353209100001',
    RecordingUrl: 'https://evil.example/steal.mp3',
  });
  const res1 = await handleVoicemailWebhook(ssrfReq, env1, {
    fetchImpl: async () => {
      fetchCalled = true;
      return new Response('nope', { status: 200 });
    },
    sleepImpl: noSleep,
  });
  assert.equal(res1.status, 200);
  assert.equal(fetchCalled, false);
  assert.equal(sent1.length, 1);
  assert.equal(sent1[0].attachments, undefined);
  assert.match(sent1[0].text, /Rejected untrusted RecordingUrl/);

  const makeValidDlReq = () =>
    makeSignedFormRequest({
      AccountSid: ACCOUNT_SID,
      CallSid: CALL_SID,
      From: '+353209100001',
      To: '+442079460001',
      RecordingUrl: RECORDING_URL,
    });

  // 2. Download HTTP 500 -> returns Hangup TwiML & honest failure message
  const { env: env2, sent: sent2 } = makeMockEnv();
  const res2 = await handleVoicemailWebhook(makeValidDlReq(), env2, {
    fetchImpl: async () => new Response('Server error', { status: 500 }),
    sleepImpl: noSleep,
  });
  assert.equal(res2.status, 200);
  assert.equal(await res2.text(), '<?xml version="1.0" encoding="UTF-8"?><Response><Hangup/></Response>');
  assert.equal(sent2[0].attachments, undefined);
  assert.match(sent2[0].text, /Audio attachment unavailable: Twilio returned HTTP 500/);

  // 3. Attachment email throws, fallback text-only email succeeds
  const fallbackSent = [];
  let sendCalls = 0;
  const { env: env3 } = makeMockEnv({
    EMAIL: {
      async send(msg) {
        sendCalls++;
        if (sendCalls === 1) {
          throw new Error('Attachment rejected');
        }
        fallbackSent.push(msg);
        return { messageId: 'msg-fallback' };
      },
    },
  });
  const res3 = await handleVoicemailWebhook(makeValidDlReq(), env3, {
    fetchImpl: async () => new Response(SAMPLE_MP3, { status: 200 }),
    sleepImpl: noSleep,
  });
  assert.equal(res3.status, 200);
  assert.equal(sendCalls, 2);
  assert.equal(fallbackSent.length, 1);
  assert.equal(fallbackSent[0].attachments, undefined);
  assert.match(fallbackSent[0].text, /sent text notification instead/);

  // 4. Both attachment and fallback email sends fail -> 502
  const { env: env4 } = makeMockEnv({
    EMAIL: {
      async send() {
        throw new Error('Upstream unavailable');
      },
    },
  });
  const res4 = await handleVoicemailWebhook(makeValidDlReq(), env4, {
    fetchImpl: async () => new Response(SAMPLE_MP3, { status: 200 }),
    sleepImpl: noSleep,
  });
  assert.equal(res4.status, 502);

  // 5. Missing RecordingUrl sends text-only alert; if EMAIL.send fails without attachment, returns 502 in 1 call
  let noAttachCalls = 0;
  const { env: env5 } = makeMockEnv({
    EMAIL: {
      async send() {
        noAttachCalls++;
        throw new Error('No-attachment failure');
      },
    },
  });
  const noUrlReq = makeSignedFormRequest({ AccountSid: ACCOUNT_SID, From: '+353209100001', To: '+442079460001' });
  assert.equal((await handleVoicemailWebhook(noUrlReq, env5, { sleepImpl: noSleep })).status, 502);
  assert.equal(noAttachCalls, 1);
});

test('enforces routing, HTTP method, signature, account SID, sanitization, and required configuration', async () => {
  const { env } = makeMockEnv();

  assert.equal(
    (await routeRequest(new Request('https://voicemail-worker.example.workers.dev/unknown', { method: 'POST' }), env)).status,
    404,
  );
  assert.equal((await handleVoicemailWebhook(new Request(WEBHOOK_URL, { method: 'GET' }), env)).status, 405);
  assert.equal((await handleInboundCall(new Request(INBOUND_URL, { method: 'GET' }), env)).status, 405);

  const badSigReq = makeSignedFormRequest({ From: '+15551234567' }, { signature: 'invalid' });
  assert.equal((await handleVoicemailWebhook(badSigReq, env)).status, 403);

  const wrongAcctReq = makeSignedFormRequest({
    AccountSid: 'AC99999999999999999999999999999999',
    From: '+15551234567',
  });
  assert.equal((await handleVoicemailWebhook(wrongAcctReq, env)).status, 403);

  const emptyAcctReq = makeSignedFormRequest({ AccountSid: '', From: '+15551234567' });
  assert.equal((await handleVoicemailWebhook(emptyAcctReq, env)).status, 403);

  assert.equal((await handleVoicemailWebhook(makeSignedFormRequest({ From: '+15551234567' }), {})).status, 500);

  // Repeat-call CRLF regression test (guards against stateful /g RegExp lastIndex bug)
  const crlfToEnv = makeMockEnv({ MAIL_TO: 'owner@example.com\r\nBcc: bad@example.com' }).env;
  assert.equal((await handleVoicemailWebhook(makeSignedFormRequest({ From: '+15551234567' }), crlfToEnv)).status, 500);
  const crlfFromEnv = makeMockEnv({ MAIL_FROM: 'a@b.c\r\nBcc: evil@example.com' }).env;
  assert.equal((await handleVoicemailWebhook(makeSignedFormRequest({ From: '+15551234567' }), crlfFromEnv)).status, 500);

  // Control char in TWILIO_SIP_URI rejected
  const badSipCtrlEnv = makeMockEnv({ TWILIO_SIP_URI: 'sip:user\x00@example.sip.twilio.com' }).env;
  assert.equal(
    (await handleInboundCall(makeSignedFormRequest({ AccountSid: ACCOUNT_SID }, { url: INBOUND_URL }), badSipCtrlEnv)).status,
    500,
  );

  assert.equal(sanitizeHeaderValue('a\x00\r\n\u2028b'), 'a b');
  assert.equal(sanitizeHeaderValue({ nested: true }), '');
  assert.equal(sanitizeHeaderValue('x'.repeat(300), 50).length, 50);
  assert.equal(
    sanitizeErrorMessage(new Error('boom https://example.com/path?token=123 end')),
    'boom [redacted-url] end',
  );
});
