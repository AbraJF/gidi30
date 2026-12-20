/*
 * slot.js — versleuteling voor de online (gehoste) versie.
 * Werkt in de browser (globaal `GidiSlot`), in de service worker (importScripts)
 * en in Node (require), allemaal met WebCrypto.
 *
 *   wachtwoord ──PBKDF2-SHA256──▶ AES-GCM-256-sleutel (niet uitleesbaar)
 *   elk bestand = 12 bytes IV ‖ versleutelde data + 16 bytes tag
 *
 * slot.json (openbaar): { versie, zout, iteraties, manifest }  — `manifest` is de
 * naam van het versleutelde manifest: { bestanden: { '<pad>': { naam, type } } }.
 */
(function (root, factory) {
  const api = factory(root);
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.GidiSlot = api;
})(typeof self !== 'undefined' ? self : globalThis, function (root) {
  'use strict';

  const IV_LENGTE = 12;
  const APP = 'app/';

  function subtle() {
    const c = root.crypto || globalThis.crypto;
    if (!c || !c.subtle) throw new Error('WebCrypto ontbreekt (alleen via https of localhost)');
    return c.subtle;
  }
  function willekeurig(n) {
    return (root.crypto || globalThis.crypto).getRandomValues(new Uint8Array(n));
  }

  /* ---------- base64 ---------- */

  function naarB64(bytes) {
    let s = '';
    const b = new Uint8Array(bytes);
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function vanB64(tekst) {
    const s = atob(tekst);
    const b = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
    return b;
  }

  /* ---------- sleutel en versleuteling ---------- */

  async function leidSleutelAf(wachtwoord, zout, iteraties) {
    const basis = await subtle().importKey('raw', new TextEncoder().encode(String(wachtwoord)), 'PBKDF2', false, ['deriveKey']);
    return subtle().deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: zout, iterations: iteraties },
      basis,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function versleutel(sleutel, data) {
    const iv = willekeurig(IV_LENGTE);
    const geheim = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv }, sleutel, data));
    const uit = new Uint8Array(IV_LENGTE + geheim.length);
    uit.set(iv, 0);
    uit.set(geheim, IV_LENGTE);
    return uit;
  }

  /** Gooit een fout bij een verkeerde sleutel of aangepaste data (GCM controleert dat). */
  async function ontsleutel(sleutel, blob) {
    const b = new Uint8Array(blob);
    if (b.length < IV_LENGTE + 16) throw new Error('te kort');
    const data = await subtle().decrypt({ name: 'AES-GCM', iv: b.subarray(0, IV_LENGTE) }, sleutel, b.subarray(IV_LENGTE));
    return new Uint8Array(data);
  }

  async function laadManifest(sleutel, slotInfo, haalBestand) {
    const blob = await haalBestand(slotInfo.manifest);
    if (!blob) throw new Error('manifest ontbreekt');
    return JSON.parse(new TextDecoder().decode(await ontsleutel(sleutel, blob)));
  }

  /** Geeft { sleutel, manifest } bij het goede wachtwoord, anders null. */
  async function probeerWachtwoord(wachtwoord, slotInfo, haalBestand) {
    if (!wachtwoord || !slotInfo) return null;
    try {
      const sleutel = await leidSleutelAf(wachtwoord, vanB64(slotInfo.zout), slotInfo.iteraties);
      return { sleutel, manifest: await laadManifest(sleutel, slotInfo, haalBestand) };
    } catch (e) {
      return null;
    }
  }

  /* ---------- paden ---------- */

  /**
   * Pad binnen de site voor een URL onder `<scope>app/`, of null als de URL daar
   * niet onder valt. Querystring en # tellen niet; map = index.html; '..' = null.
   */
  function sitePad(url, scope) {
    let u;
    let s;
    try {
      u = new URL(url);
      s = new URL(APP, scope);
    } catch (e) {
      return null;
    }
    if (u.origin !== s.origin || !u.pathname.startsWith(s.pathname)) return null;
    let pad;
    try {
      pad = decodeURIComponent(u.pathname.slice(s.pathname.length));
    } catch (e) {
      return null;
    }
    if (pad === '' || pad.endsWith('/')) pad += 'index.html';
    if (pad.split('/').some((d) => d === '..' || d === '.' || d === '')) return null;
    return pad;
  }

  /* ---------- Range (audio/video springen naar een tijdstip) ---------- */

  /**
   * Lees een Range-header voor een bestand van `grootte` bytes.
   * @returns {{start:number, eind:number}|null|'ongeldig'}  null = geen (bruikbare) range → heel bestand
   */
  function bytesBereik(header, grootte) {
    if (!header) return null;
    const m = /^bytes=(\d*)-(\d*)$/.exec(String(header).trim());
    if (!m || (m[1] === '' && m[2] === '')) return null; // meerdere ranges of onzin: heel bestand
    let start;
    let eind;
    if (m[1] === '') {
      const staart = Number(m[2]);
      if (staart === 0) return 'ongeldig';
      start = Math.max(0, grootte - staart);
      eind = grootte - 1;
    } else {
      start = Number(m[1]);
      eind = m[2] === '' ? grootte - 1 : Math.min(Number(m[2]), grootte - 1);
    }
    if (start >= grootte || start > eind) return 'ongeldig';
    return { start, eind };
  }

  /* ---------- service worker: verzoek → ontsleuteld antwoord ---------- */

  /**
   * @param {object} o
   * @param {string} o.scope                    absolute URL van de map met sw.js
   * @param {() => Promise<CryptoKey|null>} o.sleutel
   * @param {() => Promise<void>} o.wisSleutel
   * @param {() => Promise<object>} o.haalSlot   slot.json (vers)
   * @param {(naam:string) => Promise<ArrayBuffer|null>} o.haalBestand
   * @returns {(request:{url:string, mode?:string}) => Promise<Response|null>}
   */
  function maakHandler(o) {
    let cache = null; // { sleutel, manifest }

    function weiger(request, pad, reden) {
      if (request.mode === 'navigate') {
        const doel = new URL('./', o.scope);
        doel.searchParams.set('terug', pad);
        if (reden) doel.searchParams.set('reden', reden);
        return Response.redirect(doel.href, 302);
      }
      return new Response('Geen toegang', { status: 401, headers: { 'Cache-Control': 'no-store' } });
    }

    async function manifest(sleutel, vers) {
      if (!vers && cache && cache.sleutel === sleutel) return cache.manifest;
      const m = await laadManifest(sleutel, await o.haalSlot(), o.haalBestand);
      cache = { sleutel, manifest: m };
      return m;
    }

    return async function (request) {
      const pad = sitePad(request.url, o.scope);
      if (pad === null) return null;
      const sleutel = await o.sleutel();
      if (!sleutel) return weiger(request, pad);
      for (let poging = 0; poging < 2; poging++) {
        let m;
        try {
          m = await manifest(sleutel, poging > 0);
        } catch (e) {
          cache = null;
          if (e && e.name === 'OperationError') {
            // sleutel past niet meer (site opnieuw gebouwd met ander wachtwoord): opnieuw inloggen
            await o.wisSleutel();
            return weiger(request, pad, 'opnieuw');
          }
          return new Response('Even geen verbinding. Probeer het zo nog eens.', {
            status: 503,
            headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
          });
        }
        const item = m.bestanden[pad];
        const blob = item ? await o.haalBestand(item.naam) : null;
        if (!blob) continue; // misschien verouderd manifest: één keer vers proberen
        const data = await ontsleutel(sleutel, blob);
        const kop = { 'Content-Type': item.type, 'Cache-Control': 'no-store', 'Accept-Ranges': 'bytes' };
        const range = bytesBereik(request.headers && request.headers.get ? request.headers.get('range') : null, data.length);
        if (range === 'ongeldig') {
          return new Response(null, { status: 416, headers: Object.assign(kop, { 'Content-Range': 'bytes */' + data.length }) });
        }
        if (range) {
          return new Response(data.slice(range.start, range.eind + 1), {
            status: 206,
            headers: Object.assign(kop, { 'Content-Range': 'bytes ' + range.start + '-' + range.eind + '/' + data.length }),
          });
        }
        return new Response(data, { status: 200, headers: kop });
      }
      return new Response('Niet gevonden', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    };
  }

  /* ---------- sleutel bewaren (IndexedDB; ook leesbaar voor de service worker) ---------- */

  function sleutelOpslag(idb) {
    const DB = 'gidi-slot';
    const STORE = 'sleutel';
    function open() {
      return new Promise((klaar, fout) => {
        const r = idb.open(DB, 1);
        r.onupgradeneeded = () => r.result.createObjectStore(STORE);
        r.onsuccess = () => klaar(r.result);
        r.onerror = () => fout(r.error);
      });
    }
    async function doe(modus, actie) {
      const db = await open();
      try {
        return await new Promise((klaar, fout) => {
          const tx = db.transaction(STORE, modus);
          const r = actie(tx.objectStore(STORE));
          tx.oncomplete = () => klaar(r.result);
          tx.onerror = () => fout(tx.error);
        });
      } finally {
        db.close();
      }
    }
    return {
      zet: (sleutel) => doe('readwrite', (s) => s.put(sleutel, 'k')).then(() => undefined),
      haal: () => doe('readonly', (s) => s.get('k')).then((k) => k || null, () => null),
      wis: () => doe('readwrite', (s) => s.delete('k')).then(() => undefined, () => undefined),
    };
  }

  return {
    IV_LENGTE,
    APP,
    naarB64,
    vanB64,
    willekeurig,
    leidSleutelAf,
    versleutel,
    ontsleutel,
    laadManifest,
    probeerWachtwoord,
    sitePad,
    bytesBereik,
    maakHandler,
    sleutelOpslag,
  };
});
