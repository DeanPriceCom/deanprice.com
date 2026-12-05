import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { POLICY } from '../src/index.js';

const POLICY_URL = 'https://mta-sts.deanprice.com/.well-known/mta-sts.txt';

test('GET /.well-known/mta-sts.txt returns RFC 8461 enforce policy with CRLF endings', async () => {
  const res = await worker.fetch(new Request(POLICY_URL, { method: 'GET' }));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'text/plain; charset=utf-8');
  assert.equal(res.headers.get('cache-control'), 'public, max-age=300');

  const body = await res.text();
  assert.equal(body, POLICY);
  assert.equal(
    body,
    'version: STSv1\r\nmode: enforce\r\nmx: smtp.google.com\r\nmax_age: 604800\r\n',
  );
});

test('HEAD /.well-known/mta-sts.txt returns 200 with headers and empty body', async () => {
  const res = await worker.fetch(new Request(POLICY_URL, { method: 'HEAD' }));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'text/plain; charset=utf-8');
  assert.equal(res.headers.get('cache-control'), 'public, max-age=300');
  assert.equal(await res.text(), '');
});

test('POLICY satisfies RFC 8461 structural constraints', () => {
  assert.ok(POLICY.endsWith('\r\n'), 'policy must terminate with CRLF');
  assert.ok(!/(?<!\r)\n/.test(POLICY), 'policy must use CRLF line endings exclusively');

  const lines = POLICY.slice(0, -2).split('\r\n');
  assert.equal(lines[0], 'version: STSv1');

  const modeLine = lines.find((line) => line.startsWith('mode: '));
  assert.ok(['enforce', 'testing', 'none'].includes(modeLine?.slice(6)));

  const mxLines = lines.filter((line) => line.startsWith('mx: '));
  assert.ok(mxLines.length >= 1, 'policy must declare at least one mx');

  const maxAgeLine = lines.find((line) => line.startsWith('max_age: '));
  assert.ok(maxAgeLine, 'policy must declare max_age');
  const maxAge = Number(maxAgeLine.slice(9));
  assert.ok(Number.isInteger(maxAge) && maxAge > 0 && maxAge <= 31557600);
});

test('unknown paths return 404 Not Found', async () => {
  for (const path of ['/', '/.well-known/mta-sts.txt/', '/robots.txt']) {
    const res = await worker.fetch(new Request(`https://mta-sts.deanprice.com${path}`));
    assert.equal(res.status, 404, `expected 404 for ${path}`);
  }
});

test('disallowed HTTP methods return 405 Method Not Allowed', async () => {
  for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
    const res = await worker.fetch(new Request(POLICY_URL, { method }));
    assert.equal(res.status, 405, `expected 405 for ${method}`);
  }
});
