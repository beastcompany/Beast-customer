const CACHE = 'beast-shell-v4';

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    await self.clients.claim();
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)));
  })());
});

self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  if (u.pathname === '/api' || u.pathname.startsWith('/api/')) return;
  if (u.pathname === '/owner' || u.pathname.startsWith('/owner/')) return;
  e.respondWith(fetch(e.request).catch(() => caches.match(e.request)));
});
