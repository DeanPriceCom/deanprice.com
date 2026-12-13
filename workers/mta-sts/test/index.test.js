import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import worker, { POLICY } from '../src/index.js';

const POLICY_URL = 'https://mta-sts.deanprice.com/.well-known/mta-sts.txt';
const HSTS_HEADER = 'max-age=31536000; includeSubDomains; preload';
const MX_PATTERN_RE =
  /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const EXPECTED_POLICY =
  'version: STSv1\r\nmode: enforce\r\nmx: aspmx.l.google.com\r\nmx: *.aspmx.l.google.com\r\nmax_age: 604800\r\n';
const EXPECTED_POLICY_LENGTH = String(new TextEncoder().encode(EXPECTED_POLICY).byteLength);

function matchesRfc8461Mx(pattern, host) {
  const normalizedPattern = pattern.toLowerCase();
  const normalizedHost = host.toLowerCase();
  if (normalizedPattern.startsWith('*.')) {
    const firstDot = normalizedHost.indexOf('.');
    return firstDot > 0 && normalizedHost.slice(firstDot + 1) === normalizedPattern.slice(2);
  }
  return normalizedHost === normalizedPattern;
}

function assertDefensiveHeaders(res, { expectHsts = true } = {}) {
  assert.equal(res.headers.get('content-type'), 'text/plain; charset=utf-8');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-robots-tag'), 'noindex, nofollow, noarchive');
  assert.equal(
    res.headers.get('strict-transport-security'),
    expectHsts ? HSTS_HEADER : null,
  );
}

describe('workers/mta-sts', () => {
  it('GET /.well-known/mta-sts.txt returns RFC 8461 enforce policy with defensive headers', async () => {
    const res = await worker.fetch(new Request(POLICY_URL, { method: 'GET' }));
    assert.equal(res.status, 200);
    assertDefensiveHeaders(res, { expectHsts: true });
    assert.equal(res.headers.get('content-length'), EXPECTED_POLICY_LENGTH);
    assert.equal(res.headers.get('content-length'), '98');

    const body = await res.text();
    assert.equal(body, POLICY);
    assert.equal(body, EXPECTED_POLICY);
  });

  it('HEAD /.well-known/mta-sts.txt matches GET headers with an empty body', async () => {
    const getRes = await worker.fetch(new Request(POLICY_URL, { method: 'GET' }));
    const headRes = await worker.fetch(new Request(POLICY_URL, { method: 'HEAD' }));

    assert.equal(headRes.status, 200);
    assertDefensiveHeaders(headRes, { expectHsts: true });
    assert.equal(headRes.headers.get('content-length'), EXPECTED_POLICY_LENGTH);
    assert.deepEqual([...headRes.headers.entries()], [...getRes.headers.entries()]);
    assert.equal(await headRes.text(), '');
  });

  it('omits HSTS on non-canonical hosts, custom ports, and plaintext HTTP', async () => {
    const urls = [
      'http://mta-sts.deanprice.com/.well-known/mta-sts.txt',
      'https://mta-sts.deanprice.com:8443/.well-known/mta-sts.txt',
      'https://localhost:8787/.well-known/mta-sts.txt',
      'http://localhost:8787/.well-known/mta-sts.txt',
    ];
    for (const url of urls) {
      const res = await worker.fetch(new Request(url, { method: 'GET' }));
      assert.equal(res.status, 200, `expected 200 for ${url}`);
      assertDefensiveHeaders(res, { expectHsts: false });
      assert.equal(res.headers.get('content-length'), EXPECTED_POLICY_LENGTH);
    }
  });

  it('POLICY satisfies strict RFC 8461 structural constraints', () => {
    const byteLength = new TextEncoder().encode(POLICY).byteLength;
    assert.ok(byteLength > 0 && byteLength <= 65536, 'policy must fit within 64 KiB');
    assert.ok(POLICY.endsWith('\r\n'), 'policy must terminate with CRLF');
    assert.ok(!/(?<!\r)\n/.test(POLICY), 'policy must not contain bare LF');
    assert.ok(!/\r(?!\n)/.test(POLICY), 'policy must not contain bare CR');

    const lines = POLICY.slice(0, -2).split('\r\n');
    const fields = new Map();
    for (const line of lines) {
      const match = /^(version|mode|mx|max_age): (.+)$/.exec(line);
      assert.ok(match, `unexpected policy line: ${JSON.stringify(line)}`);
      const [, key, value] = match;
      if (!fields.has(key)) fields.set(key, []);
      fields.get(key).push(value);
    }

    assert.deepEqual(fields.get('version'), ['STSv1']);
    assert.equal(fields.get('mode')?.length, 1);
    const mode = fields.get('mode')[0];
    assert.ok(['enforce', 'testing', 'none'].includes(mode));

    const mxValues = fields.get('mx') ?? [];
    if (mode !== 'none') {
      assert.ok(mxValues.length >= 1, 'policy must declare at least one mx');
    }
    for (const mx of mxValues) {
      assert.match(mx, MX_PATTERN_RE, `invalid mx pattern: ${JSON.stringify(mx)}`);
    }

    assert.equal(fields.get('max_age')?.length, 1);
    const rawMaxAge = fields.get('max_age')[0];
    assert.match(rawMaxAge, /^\d{1,10}$/, 'max_age must be 1-10 ASCII digits');
    const maxAge = Number(rawMaxAge);
    assert.ok(maxAge > 0 && maxAge <= 31557600);

    const allowedHosts = [
      'aspmx.l.google.com',
      'alt1.aspmx.l.google.com',
      'alt2.aspmx.l.google.com',
      'alt3.aspmx.l.google.com',
      'alt4.aspmx.l.google.com',
    ];
    for (const host of allowedHosts) {
      assert.ok(
        mxValues.some((pattern) => matchesRfc8461Mx(pattern, host)),
        `policy must allow Google MX host ${host}`,
      );
    }

    const disallowedHosts = [
      'smtp.google.com',
      'evil.example.com',
      'foo.alt1.aspmx.l.google.com',
      'l.google.com',
      'mail.google.com',
    ];
    for (const host of disallowedHosts) {
      assert.ok(
        !mxValues.some((pattern) => matchesRfc8461Mx(pattern, host)),
        `policy must not allow unrelated host ${host}`,
      );
    }
  });

  it('unknown paths return 404 across GET, HEAD, and POST with empty body on HEAD', async () => {
    const paths = ['/', '/.well-known/mta-sts.txt/', '/robots.txt', '/.well-known/MTA-STS.TXT'];
    for (const path of paths) {
      const url = `https://mta-sts.deanprice.com${path}`;

      const getRes = await worker.fetch(new Request(url, { method: 'GET' }));
      assert.equal(getRes.status, 404, `expected GET 404 for ${path}`);
      assertDefensiveHeaders(getRes, { expectHsts: true });
      assert.equal(getRes.headers.get('content-length'), '9');
      assert.equal(await getRes.text(), 'Not Found');

      const headRes = await worker.fetch(new Request(url, { method: 'HEAD' }));
      assert.equal(headRes.status, 404, `expected HEAD 404 for ${path}`);
      assertDefensiveHeaders(headRes, { expectHsts: true });
      assert.equal(headRes.headers.get('content-length'), '9');
      assert.equal(await headRes.text(), '');

      const postRes = await worker.fetch(new Request(url, { method: 'POST' }));
      assert.equal(postRes.status, 404, `expected POST 404 (not 405) for ${path}`);
      assertDefensiveHeaders(postRes, { expectHsts: true });
      assert.equal(postRes.headers.get('allow'), null);
    }
  });

  it('disallowed HTTP methods on /.well-known/mta-sts.txt return 405 with Allow: GET, HEAD', async () => {
    for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
      const res = await worker.fetch(new Request(POLICY_URL, { method }));
      assert.equal(res.status, 405, `expected 405 for ${method}`);
      assertDefensiveHeaders(res, { expectHsts: true });
      assert.equal(res.headers.get('allow'), 'GET, HEAD');
      assert.equal(res.headers.get('content-length'), '18');
      assert.equal(await res.text(), 'Method Not Allowed');
    }
  });
});
