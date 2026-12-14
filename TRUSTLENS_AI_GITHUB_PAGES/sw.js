// TrustLens AI 2.0 — Service Worker for Offline & Standalone PWA Execution
const CACHE_NAME = 'trustlens-ai-v2.1.0-github-pages';
const STATIC_ASSETS = [
  './',
  './index.html',
  './manifest.json',
  './icon.svg',
  './icon-192.png',
  './icon-512.png',
  './assets/bg-login.jpg',
  './assets/bg-globe-hud.jpg',
  './assets/bg-world-hud.jpg',
  './engine/cyberGlobe.js',
  './engine/i18n.js',
  './engine/safeDom.js',
  './engine/urlNormalizer.js',
  './engine/phishingRules.js',
  './engine/onDeviceMl.js',
  './engine/riskEngine.js',
  './engine/index.js',
  './engine/brandShield.js',
  './engine/scamAnalyzers.js',
  './engine/visualShield.js',
  './engine/historyStore.js',
  './engine/authManager.js'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      return cache.addAll(STATIC_ASSETS).catch((err) => {
        console.warn('TrustLens SW pre-cache non-fatal error:', err);
      });
    })
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => {
      return Promise.all(
        keys.map((key) => {
          if (key !== CACHE_NAME) {
            return caches.delete(key);
          }
        })
      );
    }).then(() => clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;

  const reqUrl = new URL(event.request.url);
  // Only cache same-origin static assets; never cache API calls or sensitive query URLs
  if (reqUrl.origin !== self.location.origin || reqUrl.pathname.startsWith('/api/')) {
    return;
  }

  // Fast Stale-While-Revalidate for instant loading (serves cached copy immediately, refreshes in background)
  event.respondWith(
    caches.match(event.request).then((cachedResponse) => {
      const networkFetch = fetch(event.request)
        .then((networkResponse) => {
          if (networkResponse && networkResponse.status === 200 && networkResponse.type === 'basic') {
            const responseToCache = networkResponse.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(event.request, responseToCache));
          }
          return networkResponse;
        })
        .catch(() => {
          if (cachedResponse) return cachedResponse;
          if (event.request.mode === 'navigate') {
            return caches.match('./index.html') || caches.match('./');
          }
        });

      return cachedResponse || networkFetch;
    })
  );
});
