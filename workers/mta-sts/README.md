# MTA-STS Policy Worker (`mta-sts.deanprice.com`)

A zero-dependency Cloudflare Worker serving the RFC 8461 MTA-STS policy for `deanprice.com` at `https://mta-sts.deanprice.com/.well-known/mta-sts.txt`.

## Current Policy

```text
version: STSv1
mode: enforce
mx: smtp.google.com
max_age: 604800
```

Paired DNS TXT record:

```text
_mta-sts.deanprice.com  TXT  "v=STSv1; id=2026120501"
```

---

## Updating the Policy (Order Matters)

Per RFC 8461, always deploy the updated HTTPS policy **before** changing the DNS TXT `id=` so sending MTAs never fetch a stale policy after observing a new ID:

1. Edit `POLICY` in `src/index.js` and run tests:

   ```powershell
   cd workers/mta-sts
   node --test
   ```

2. Deploy the Worker and verify the live HTTPS endpoint returns `HTTP 200` with the new body:

   ```powershell
   wrangler deploy
   curl.exe -sSi https://mta-sts.deanprice.com/.well-known/mta-sts.txt
   ```

3. Bump the `id=` value (e.g. `YYYYMMDDNN`) in the `_mta-sts.deanprice.com` DNS TXT record (via Cloudflare Dashboard or `cf dns records edit`).

---

## Changing Mail Providers (MX Migration)

Because `max_age` is `604800` (7 days), sending mail servers may cache the `mx: smtp.google.com` requirement for up to 7 days.

Before changing `deanprice.com` MX records away from `smtp.google.com`:
1. Either add the new `mx:` host(s) alongside `smtp.google.com` (or switch `mode: testing` / lower `max_age`), deploy the Worker, and bump `_mta-sts.deanprice.com` `id=`.
2. Wait at least one full `max_age` window (7 days) before switching DNS MX records.
3. After migration completes cleanly in TLS-RPT reports, remove the old `mx:` entry, restore `mode: enforce` and `max_age: 604800`, deploy, and bump `id=` again.

---

## Local Testing

```powershell
cd workers/mta-sts
node --test
wrangler dev
```
