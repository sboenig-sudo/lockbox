'use strict';
const CACHE='lockbox-shell-0.2.0';
const FILES=['./index.html','./style.css','./app.js','./lan.js','./pdf.js','./pdf.worker.js','./manifest.webmanifest','./icon-192.png','./icon-512.png'];
self.addEventListener('install',event=>{event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(FILES)));});
// Do not forcibly activate an updated worker while the old app is in use.
self.addEventListener('activate',event=>{event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('lockbox-shell-')&&k!==CACHE).map(k=>caches.delete(k)))));});
self.addEventListener('fetch',event=>{const url=new URL(event.request.url);if(event.request.method!=='GET'||url.origin!==self.location.origin)return;
if(event.request.mode==='navigate'){event.respondWith(caches.match(new URL('./index.html',self.location.href)).then(r=>r||Response.error()));return;}
const allowed=FILES.map(f=>new URL(f,self.location.href).href);
if(allowed.includes(url.href)){event.respondWith(caches.match(event.request).then(r=>r||Response.error()));}
});
