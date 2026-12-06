const STATIC_CACHE = 'dean-price-vault-CACHE_VERSION_PLACEHOLDER';

const ASSETS_TO_CACHE = [
  '/',
  '/manifest.json',
  '/wasm_exec.js',
  '/main.wasm',
  '/icon-192.png',
  '/icon-512.png',
  '/favicon.ico',
  '/favicon.svg'
];

function reportSWError(type, detail) {
  if (!navigator.onLine) return;
  fetch('/api/report', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: type,
      detail: detail,
      url: '/sw.js',
      ts: Date.now()
    }),
    keepalive: true
  }).catch(() => {});
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    Promise.all(
      ASSETS_TO_CACHE.map((asset) =>
        fetch(asset)
          .catch((fetchErr) => {
            throw new Error(fetchErr && fetchErr.message || String(fetchErr));
          })
          .then((response) => {
            if (response.redirected) {
              throw new Error(`Refusing to precache redirected response for ${asset}`);
            }
            if (!response.ok || response.status === 206) {
              const httpErr = new Error(`Failed to precache ${asset}: HTTP ${response.status}`);
              httpErr.isHttpError = true;
              throw httpErr;
            }
            return [asset, response];
          })
      )
    )
      .then((entries) =>
        caches.open(STATIC_CACHE).then((cache) => {
          console.log('[Service Worker] Caching core assets');
          return Promise.all(entries.map(([asset, response]) => cache.put(asset, response)));
        })
      )
      .then(() => self.skipWaiting())
      .catch((err) => {
        if (err && err.isHttpError) {
          reportSWError('sw_install_failure', err.message);
        }
        throw err;
      })
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((cacheNames) => {
      return Promise.all(
        cacheNames
          .filter((cacheName) => cacheName.startsWith('dean-price-vault-') && cacheName !== STATIC_CACHE)
          .map((cacheName) => {
            console.log('[Service Worker] Deleting old cache:', cacheName);
            return caches.delete(cacheName);
          })
      );
    }).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;

  if (!event.request.url.startsWith(self.location.origin)) return;

  const url = new URL(event.request.url);

  // Allow Cloudflare edge to handle platform endpoints, Easter egg, Go vanity module, and static papers natively
  if (url.pathname.startsWith('/cdn-cgi/') ||
      url.pathname === '/easter-egg' || url.pathname.startsWith('/easter-egg/') ||
      url.pathname === '/wasm-contact-cipher' || url.pathname.startsWith('/wasm-contact-cipher/') ||
      url.pathname === '/papers' || url.pathname.startsWith('/papers/')) return;

  // Navigation requests (HTML document): Network-First with tight timeout fallback
  if (event.request.mode === 'navigate' || url.pathname === '/' || url.pathname === '/index.html') {
    const TIMEOUT_MS = 1200;
    const isRootDoc = url.pathname === '/' || url.pathname === '/index.html';

    event.respondWith(
      (async () => {
        const cache = await caches.open(STATIC_CACHE);

        const timeoutPromise = new Promise((resolve) => setTimeout(resolve, TIMEOUT_MS));
        let cachePutPromise;
        const fetchPromise = fetch(event.request).then((response) => {
          if (
            isRootDoc &&
            response &&
            response.ok &&
            !url.search &&
            (response.headers.get('content-type') || '').includes('text/html')
          ) {
            const copy = response.clone();
            cachePutPromise = cache.put('/', copy).catch(() => {});
          }
          return response;
        }).catch(() => null);

        event.waitUntil(fetchPromise.then(() => cachePutPromise));

        const networkResponse = await Promise.race([fetchPromise, timeoutPromise.then(() => null)]);

        if (networkResponse) {
          return networkResponse;
        }

        // Offline or network timeout -> serve cached version (ignoring query strings like ?utm_source=pwa)
        const cached = await cache.match(event.request, { ignoreSearch: true }) || (isRootDoc ? await cache.match('/') : null);
        if (cached) {
          return cached;
        }

        // Final fallback if not in cache yet
        return (await fetchPromise) || Response.error();
      })()
    );
    return;
  }

  // Static Assets: Cache-First
  event.respondWith(
    caches.match(event.request).then((cachedResponse) => {
      return cachedResponse || fetch(event.request);
    })
  );
});