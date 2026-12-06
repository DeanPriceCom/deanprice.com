class CountryInjector {
  constructor(country) {
    this.country = country;
  }
  element(element) {
    element.prepend(`<meta name="cf-country" content="${this.country}">\n`, { html: true });
  }
}

class RobotsRewriter {
  element(element) {
    element.setAttribute("content", "noindex, nofollow, noarchive, nosnippet");
  }
}

const ALIAS_ROBOTS_TXT = `# Disallow AI models, training scrapers, and web archives
User-agent: GPTBot
User-agent: ChatGPT-User
User-agent: OAI-SearchBot
User-agent: ClaudeBot
User-agent: Claude-User
User-agent: Claude-SearchBot
User-agent: GrokBot
User-agent: xAI-Grok
User-agent: Applebot-Extended
User-agent: DuckAssistBot
User-agent: Google-Extended
User-agent: Google-Agent
User-agent: Google-CloudVertexBot
User-agent: Google-Lens
User-agent: Gemini-Deep-Research
User-agent: Google-GeminiNotebook
User-agent: Google-NotebookLM
User-agent: GoogleOther
User-agent: CCBot
User-agent: PerplexityBot
User-agent: Perplexity-User
User-agent: MistralAI-User
User-agent: MistralAI-Index
User-agent: Bytespider
User-agent: Amazonbot
User-agent: meta-externalagent
User-agent: cohere-ai
User-agent: YouBot
User-agent: AI2Bot
User-agent: ia_archiver
User-agent: archive.org_bot
User-agent: special_archiver
User-agent: archive.today
User-agent: DeepSeekBot
User-agent: Grok-Web
User-agent: xAI-Bot
User-agent: xAI-SearchBot
User-agent: meta-externalfetcher
User-agent: meta-webindexer
Disallow: /

# Allow Search Indexers and Social Bots to fetch root so they read noindex & OG tags
User-agent: Googlebot
User-agent: Google-InspectionTool
User-agent: Bravebot
User-agent: Bingbot
User-agent: DuckDuckBot
User-agent: Slurp
User-agent: WhatsApp
User-agent: TelegramBot
User-agent: Twitterbot
User-agent: LinkedInBot
User-agent: Pinterestbot
User-agent: Applebot
User-agent: FacebookExternalHit
User-agent: Facebot
User-agent: Slackbot
User-agent: Slackbot-LinkExpanding
User-agent: Discordbot
User-agent: Brave-CommandBot
User-agent: Baiduspider
User-agent: Yandex
User-agent: Seznambot
User-agent: Yeti
User-agent: NaverBot
User-agent: Sogou web spider
Allow: /$
Allow: /index.html
Allow: /manifest.json
Allow: /favicon.ico
Allow: /*.png
Allow: /*.svg
Allow: /main.wasm
Allow: /wasm_exec.js
Allow: /sw.js
Allow: /wasm-contact-cipher*
Disallow: /

# Catch-all for other crawlers
User-agent: *
Disallow: /
`;

const PRIVATE_IPV4_REGEX = /^(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2})$/;
const PAGES_DEV_ROOT = "deanprice-com.pages.dev";
const PAGES_DEV_SUFFIX = ".deanprice-com.pages.dev";

function isPagesDevHost(hostname) {
  if (hostname === PAGES_DEV_ROOT) return true;
  if (hostname.length <= PAGES_DEV_SUFFIX.length || !hostname.endsWith(PAGES_DEV_SUFFIX)) {
    return false;
  }
  const prefix = hostname.slice(0, -PAGES_DEV_SUFFIX.length);
  return prefix.length > 0 && !prefix.includes(".");
}

export async function onRequest(context) {
  const url = new URL(context.request.url);
  const hostname = url.hostname.toLowerCase();
  const isPagesDev = isPagesDevHost(hostname);
  const cleanHost = hostname.replace(/^www\./, "");
  const isAliasDomain = cleanHost === "deanprice.uk" ||
                        cleanHost === "deanprice.tr" ||
                        cleanHost === "deanprice.ie" ||
                        isPagesDev;

  // Dynamic /robots.txt handling for alias domains vs primary .com
  if (url.pathname === "/robots.txt") {
    if (isAliasDomain) {
      return new Response(ALIAS_ROBOTS_TXT, {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
          "X-Robots-Tag": "noindex, nofollow, noarchive",
          "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"
        }
      });
    }
    return await context.next();
  }

  const response = await context.next();

  const contentType = response.headers.get("content-type") || "";
  if (!contentType.includes("text/html")) {
    return response;
  }

  const isDevOrPreview = hostname === "localhost" ||
                         hostname === "127.0.0.1" ||
                         hostname === "::1" ||
                         hostname === "[::1]" ||
                         hostname === "" ||
                         isPagesDev ||
                         hostname.endsWith(".local") ||
                         hostname.endsWith(".lan") ||
                         hostname.endsWith(".ts.net") ||
                         PRIVATE_IPV4_REGEX.test(hostname);

  let rawCountry = "";
  if (cleanHost === "deanprice.uk") {
    rawCountry = "GB";
  } else if (cleanHost === "deanprice.tr") {
    rawCountry = "TR";
  } else if (cleanHost === "deanprice.ie") {
    rawCountry = "IE";
  } else {
    const queryCountry = isDevOrPreview
      ? url.searchParams.get("country")
      : null;
    rawCountry = queryCountry || context.request.cf?.country || context.request.headers.get("CF-IPCountry") || "";
  }

  const country = /^(?:[A-Za-z]{2}|[Tt]1)$/.test(rawCountry) ? rawCountry.toUpperCase() : "";

  let rewriter = new HTMLRewriter()
    .on("head", new CountryInjector(country));

  if (isAliasDomain) {
    rewriter = rewriter.on('meta[name="robots"]', new RobotsRewriter());
  }

  const transformed = rewriter.transform(response);

  // Prevent upstream CDN caching or cross-origin reading of personalized Geo HTML
  const headers = new Headers(transformed.headers);
  headers.delete("Access-Control-Allow-Origin");
  headers.set("Cache-Control", "private, no-cache, no-store, must-revalidate");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");

  if (isAliasDomain) {
    headers.set("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet");
  } else {
    headers.set("Link", '</llms.txt>; rel="alternate"; type="text/plain"; title="LLM Context", </llms-full.txt>; rel="alternate"; type="text/plain"; title="LLM Full Context"');
    const isTestOrError = isDevOrPreview && (
      url.searchParams.has("shield") ||
      url.searchParams.get("decoy")?.trim().toLowerCase() === "raw"
    );
    if (isTestOrError) {
      headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
    }
  }

  return new Response(transformed.body, {
    status: transformed.status,
    statusText: transformed.statusText,
    headers: headers
  });
}

