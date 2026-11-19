const CACHE = 'shijian-v14';

const ASSETS = [
  './',
  './index.html',
  './styles.css',
  './app.js',
  './manifest.webmanifest',
  './icons/icon-192.png',
  './icons/app-warm-192.png',
  './icons/app-green-192.png',
  './icons/app-black-192.png',
  './icons/app-clay-192.png',
  './icons/icon-512.png',
  './icons/icon-512-maskable.png',
  './icons/apple-touch-icon.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) => cache.addAll(ASSETS))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

// 去掉 ?v= 版本参数后作为缓存键，避免版本号变化导致离线缓存失效
function cacheKey(url) {
  try {
    const u = new URL(url);
    u.searchParams.delete('v');
    return u.toString();
  } catch (err) {
    return url;
  }
}

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;

  const key = cacheKey(request.url);

  // 一律网络优先，并绕过浏览器 HTTP 缓存：保证改动立即可见，离线时才回退缓存
  event.respondWith(
    fetch(request, { cache: 'no-store' })
      .then((response) => {
        const copy = response.clone();
        caches.open(CACHE).then((cache) => cache.put(key, copy)).catch(() => {});
        return response;
      })
      .catch(() => {
        return caches.match(key).then((hit) => {
          if (hit) return hit;
          if (request.mode === 'navigate') return caches.match('./index.html');
          return Response.error();
        });
      })
  );
});
