export const POLICY = [
  "version: STSv1",
  "mode: enforce",
  "mx: smtp.google.com",
  "max_age: 604800",
].join("\r\n") + "\r\n";

export default {
  async fetch(request) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405 });
    }
    const { pathname } = new URL(request.url);
    if (pathname === "/.well-known/mta-sts.txt") {
      return new Response(request.method === "HEAD" ? null : POLICY, {
        status: 200,
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "public, max-age=300",
        },
      });
    }
    return new Response("Not Found", { status: 404 });
  },
};
