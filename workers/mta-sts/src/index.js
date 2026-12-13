export const POLICY = [
  "version: STSv1",
  "mode: enforce",
  "mx: aspmx.l.google.com",
  "mx: *.aspmx.l.google.com",
  "max_age: 604800",
].join("\r\n") + "\r\n";

const CANONICAL_HOST = "mta-sts.deanprice.com";
const HSTS_HEADER = "max-age=31536000; includeSubDomains; preload";
const encoder = new TextEncoder();
const POLICY_BYTES = encoder.encode(POLICY);
const NOT_FOUND_BYTES = encoder.encode("Not Found");
const METHOD_NOT_ALLOWED_BYTES = encoder.encode("Method Not Allowed");

function textResponse(bytes, status, isCanonicalHttps, isHead, extraHeaders = {}) {
  const headers = {
    "content-type": "text/plain; charset=utf-8",
    "content-length": String(bytes.byteLength),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-robots-tag": "noindex, nofollow, noarchive",
    ...extraHeaders,
  };
  if (isCanonicalHttps) {
    headers["strict-transport-security"] = HSTS_HEADER;
  }
  return new Response(isHead ? null : bytes, { status, headers });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const isCanonicalHttps =
      url.protocol === "https:" &&
      url.hostname === CANONICAL_HOST &&
      url.port === "";
    const isHead = request.method === "HEAD";

    if (url.pathname !== "/.well-known/mta-sts.txt") {
      return textResponse(NOT_FOUND_BYTES, 404, isCanonicalHttps, isHead);
    }
    if (request.method !== "GET" && !isHead) {
      return textResponse(METHOD_NOT_ALLOWED_BYTES, 405, isCanonicalHttps, false, {
        allow: "GET, HEAD",
      });
    }
    return textResponse(POLICY_BYTES, 200, isCanonicalHttps, isHead);
  },
};
