# Twilio Inbound SIP + Voicemail → Cloudflare Email Sending Worker

A zero-dependency Cloudflare Worker handling inbound Twilio calls (`/inbound`) and voicemail MP3 email delivery (`/voicemail`) via Cloudflare's native `send_email` binding.

## Routes

- **`POST /inbound`** — Validates `X-Twilio-Signature` and serves TwiML via signed `?step=` transitions:
  1. Initial call: rings `TWILIO_SIP_URI` (SIP client) for 20 seconds (`action="/inbound?step=dialed"`).
  2. `?step=dialed`: hangs up if answered or canceled; otherwise plays a `Polly.Emma-Neural` (`en-GB`) greeting and records up to 120s audio (`action="/inbound?step=recorded"`, `transcribe="false"`, `recordingStatusCallback="/voicemail"`, `recordingStatusCallbackEvent="completed"`).
  3. `?step=recorded`: says *"Thank you. Goodbye."* and hangs up (never loops back to dial).
- **`POST /voicemail`** (also accepts `POST /`) — Validates `X-Twilio-Signature`, streams the protected Twilio `.mp3` recording with strict host/Account SID validation, Basic Auth stripping on CDN/S3 redirects, and a 15 MiB byte cap, resolves caller/called numbers privately via Twilio's Calls API (avoiding phone numbers in URL logs), and emails the MP3 attachment via `env.EMAIL.send()` (falling back to a text-only alert if attachment delivery fails).

---

## 1. Cloudflare Setup (Safe with Existing Mail Host)

1. Enable **Cloudflare Email Sending** on `deanprice.com` (`wrangler email sending enable deanprice.com`) — adds `cf-bounce.deanprice.com` (MX/SPF), `cf-bounce._domainkey.deanprice.com` (DKIM), and `_dmarc.deanprice.com` (if none exists) without modifying apex MX or apex SPF records.
2. Verify your destination email address under **Email Routing → Destination Addresses** (`wrangler email routing addresses create <email>`).

---

## 2. Secrets & Deployment

Run from `workers/voicemail/`:

```powershell
cd workers/voicemail

wrangler secret put TWILIO_ACCOUNT_SID
wrangler secret put TWILIO_AUTH_TOKEN
wrangler secret put TWILIO_SIP_URI   # sip:<user>@<domain>.sip.twilio.com
wrangler secret put MAIL_FROM        # sender on your Email Sending-enabled domain (e.g. voicemail@example.com)
wrangler secret put MAIL_TO          # verified destination address

wrangler deploy
```

---

## 3. Twilio Phone Number Configuration

On your active Twilio phone number (**Voice → A call comes in**):
- **Configure with:** Webhook
- **URL:** `https://deanprice-voicemail.<your-subdomain>.workers.dev/inbound` (`HTTP POST`)

Your SIP client registration and outbound SIP settings stay untouched.

---

## 4. Local Testing

Run the zero-dependency unit tests:

```powershell
cd workers/voicemail
node --test
```

For local Wrangler emulation, copy `.dev.vars.example` to `.dev.vars` (gitignored) and run:

```powershell
wrangler dev
```
