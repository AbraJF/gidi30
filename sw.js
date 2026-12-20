/*
 * sw.js — service worker van de online versie.
 * Vangt alle verzoeken onder app/ af, haalt het versleutelde bestand op (k/<naam>.bin),
 * ontsleutelt het met de bewaarde sleutel en geeft het door aan de pagina.
 * Zonder (geldige) sleutel: terug naar de inlogpagina.
 */
/* global importScripts, GidiSlot */
importScripts('slot.js');

const opslag = GidiSlot.sleutelOpslag(self.indexedDB);
const scope = self.registration.scope;

const behandel = GidiSlot.maakHandler({
  scope,
  sleutel: () => opslag.haal(),
  wisSleutel: () => opslag.wis(),
  haalSlot: () => fetch(new URL('slot.json', scope), { cache: 'no-store' }).then((r) => r.json()),
  haalBestand: (naam) => fetch(new URL('k/' + naam, scope), { cache: 'no-cache' }).then((r) => (r.ok ? r.arrayBuffer() : null)),
});

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET' || GidiSlot.sitePad(e.request.url, scope) === null) return;
  e.respondWith(behandel(e.request));
});
