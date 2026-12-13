# MTA-STS Policy Worker (`mta-sts.deanprice.com`)

A zero-dependency Cloudflare Worker serving the RFC 8461 MTA-STS policy for `deanprice.com` at `https://mta-sts.deanprice.com/.well-known/mta-sts.txt`.

## Current Policy

```text
version: STSv1
mode: enforce
mx: aspmx.l.google.com
mx: *.aspmx.l.google.com
max_age: 604800
```

* `aspmx.l.google.com` and `*.aspmx.l.google.com` cover Google Workspace's 5-record MX set (`aspmx.l.google.com` and `alt1`–`alt4.aspmx.l.google.com`; RFC 8461 wildcards match a single leftmost label).

Paired DNS TXT records (RFC 8461 MTA-STS + RFC 8460 TLS-RPT):

```text
_mta-sts.deanprice.com    TXT  "v=STSv1; id=2026121301"
_smtp._tls.deanprice.com  TXT  "v=TLSRPTv1; rua=mailto:<tls-rpt-address>"
```

---

## Updating the Policy (Order Matters)

Per RFC 8461, whenever `POLICY` changes, deploy the updated HTTPS policy **before** changing the `_mta-sts.deanprice.com` DNS TXT `id=` so sending MTAs never fetch a stale policy after observing a new ID. Because the Worker serves `Cache-Control: no-store`, it is safe to bump `id=` immediately after confirming live `HTTP 200`.

> **Note:** Worker code/header-only deploys where `POLICY` bytes do not change do **not** require bumping the `_mta-sts.deanprice.com` DNS TXT `id=`.

1. Edit `POLICY` in `src/index.js` and run tests (requires Node 22+):

   ```powershell
   cd workers/mta-sts
   node --test
   ```

2. Deploy the Worker (requires globally installed `wrangler`) and verify the live HTTPS endpoint returns `HTTP 200` with zero redirects and the updated body:

   ```powershell
   wrangler deploy
   curl.exe -sSi https://mta-sts.deanprice.com/.well-known/mta-sts.txt
   ```

3. Bump the `id=` value (e.g. `YYYYMMDDNN`) in the `_mta-sts.deanprice.com` DNS TXT record (via Cloudflare Dashboard or optionally `cf dns records edit`).

---

## Changing Mail Providers (MX Migration)

Because `max_age` is `604800` (7 days), sending mail servers may cache the current `mx:` host requirements for up to 7 days.

Before changing `deanprice.com` MX records away from the current `mx:` host(s):
1. **Preferred (zero TLS downgrade window):** Add the new `mx:` host(s) alongside the existing `mx:` host(s) while keeping `mode: enforce`, deploy the Worker, and bump `_mta-sts.deanprice.com` `id=`. *(Fallback only if destination MX hostnames are not finalized: temporarily switch to `mode: testing`, optionally lowering `max_age` to shorten later transitions.)*
2. Wait at least one full previous `max_age` window (7 days) before switching DNS MX records.
3. After switching DNS MX records, wait for the old MX record's DNS TTL to drain and confirm clean delivery to the new MX in TLS-RPT reports. Then remove the old `mx:` entry, ensure `mode: enforce` and `max_age: 604800`, deploy, and bump `id=` again.

---

## Cloudflare Zone Prerequisites

* **Always Use HTTPS & TLS 1.2+:** Enabled on `deanprice.com` (RFC 8461 §3.3 requires HTTPS with TLS 1.2+ and valid certificates).
* **No Redirects:** Ensure no Redirect Rules or Bulk Redirects match `https://mta-sts.deanprice.com/.well-known/mta-sts.txt` (sending MTAs must not follow HTTP `3xx` redirects).
* **WAF / Bot Fight Mode:** Exempt `mta-sts.deanprice.com` from managed/JS challenges so automated sending MTAs never receive HTML `403` challenges.

---

## Local Testing

Requires Node 22+ and globally installed `wrangler`:

```powershell
cd workers/mta-sts
node --test
wrangler dev
```
