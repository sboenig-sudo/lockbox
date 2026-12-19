'use strict';
const CACHE='lockbox-shell-0.4.2';
const FILES=['index.html','style.css','app.js','lan.js','qr-libs.js','qr-pair.js','pdf.js','pdf.worker.js','manifest.webmanifest','icon-192.png','icon-512.png'].map(file=>new URL(file,self.registration.scope).href);

self.addEventListener('install',event=>{
  event.waitUntil((async()=>{
    const cache=await caches.open(CACHE);
    await cache.addAll(FILES.map(url=>new Request(url,{cache:'reload'})));
    // Keep an active application consistent until its windows are closed.
  })());
});
self.addEventListener('activate',event=>{
  event.waitUntil((async()=>{
    const keys=await caches.keys();
    await Promise.all(keys.filter(key=>key.startsWith('lockbox-shell-')&&key!==CACHE).map(key=>caches.delete(key)));
  })());
});
self.addEventListener('fetch',event=>{
  const request=event.request;
  if(request.method!=='GET'||new URL(request.url).origin!==self.location.origin)return;
  const url=request.mode==='navigate'?FILES[0]:request.url;
  if(FILES.includes(url))event.respondWith(caches.open(CACHE).then(cache=>cache.match(url)).then(response=>response||Response.error()));
});
