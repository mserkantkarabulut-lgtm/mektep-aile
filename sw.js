/* Aile kasası — service worker: kilitli dosyaları telefonda açar, internetsiz çalışmayı sağlar.
 * Bu dosya herkese açıktır; içinde hiçbir içerik yoktur. Uygulamanın bütün dosyaları "d/" klasöründe
 * aile anahtarıyla kilitli durur (AES-256-CBC + HMAC-SHA256), dosya adları da anahtardan türetilir.
 * Anahtar telefonda, aile şifresiyle (ya da davet QR'ıyla) açılır ve yalnızca bu telefonun IndexedDB'sinde saklanır.
 */
const SURUM = "2.2.0-e41b048497";
const KABUK = "mektep-kabuk-" + SURUM;
const SES = "mektep-ses", HADIS = "mektep-hadis", FOTO = "mektep-foto", MODEL = "mektep-transformers-3.8.1";
const KOK = new URL("./", self.registration.scope);
const enc = new TextEncoder();

// ---------------------------------------------------------------- anahtar
const vt = () => new Promise((tamam, hata) => {
  const r = indexedDB.open("mektep-kasa", 1);
  r.onupgradeneeded = () => r.result.createObjectStore("anahtar");
  r.onsuccess = () => tamam(r.result);
  r.onerror = () => hata(r.error);
});
async function hamAnahtar() {
  const db = await vt();
  return new Promise((tamam) => {
    const q = db.transaction("anahtar").objectStore("anahtar").get("k");
    q.onsuccess = () => tamam(q.result || null);
    q.onerror = () => tamam(null);
  });
}
const hmacAnahtar = (ham) => crypto.subtle.importKey("raw", ham, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
const imzala = async (k, veri) => new Uint8Array(await crypto.subtle.sign("HMAC", k, typeof veri === "string" ? enc.encode(veri) : veri));
const onaltilik = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
let anahtarSozu = null;
function anahtar() { // {kimlik, sifre (AES), imza (HMAC), ad (HMAC)} ya da null
  if (!anahtarSozu) {
    anahtarSozu = (async () => {
      const kayit = await hamAnahtar();
      if (!kayit || !kayit.ham) { anahtarSozu = null; return null; } // henüz giriş yapılmadı: sonra yeniden bakılır
      const ana = await hmacAnahtar(kayit.ham);
      const alt = async (ad) => imzala(ana, ad);
      return {
        kimlik: kayit.kimlik,
        sifre: await crypto.subtle.importKey("raw", await alt("mektep-sifre"), { name: "AES-CBC" }, false, ["decrypt"]),
        imza: await hmacAnahtar(await alt("mektep-imza")),
        ad: await hmacAnahtar(await alt("mektep-ad")),
      };
    })().catch(() => null);
  }
  return anahtarSozu;
}
const adlar = new Map();
async function gizliAd(a, yol) {
  let v = adlar.get(yol);
  if (!v) { v = onaltilik(await imzala(a.ad, yol)).slice(0, 24); adlar.set(yol, v); }
  return v;
}

// ---------------------------------------------------------------- kilit açma
// Eski telefonlarda (DecompressionStream yoksa) gzip açıcı; importScripts yalnızca ilk yüklemede çağrılabilir
if (typeof DecompressionStream === "undefined") importScripts("fflate.js");
async function gzipAc(u8) {
  if (typeof DecompressionStream !== "undefined") {
    return new Uint8Array(await new Response(new Blob([u8]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
  }
  return self.fflate.gunzipSync(u8);
}
async function kilidiAc(a, yol, tampon) {
  const b = new Uint8Array(tampon);
  if (b.length < 3 + 1 + 16 + 16 + 32 || b[0] !== 0x4d || b[1] !== 0x4b || b[2] !== 0x31) throw new Error("bozuk dosya");
  const bayrak = b[3], iv = b.subarray(4, 20), sifreli = b.subarray(20, b.length - 32), etiket = b.subarray(b.length - 32);
  const yolB = enc.encode(yol), imzali = new Uint8Array(yolB.length + 1 + 1 + 16 + sifreli.length);
  imzali.set(yolB, 0); imzali[yolB.length] = 0; imzali[yolB.length + 1] = bayrak; imzali.set(iv, yolB.length + 2); imzali.set(sifreli, yolB.length + 18);
  if (!(await crypto.subtle.verify("HMAC", a.imza, etiket, imzali))) throw new Error("imza tutmadı");
  let acik = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv }, a.sifre, sifreli));
  if (bayrak & 1) acik = await gzipAc(acik);
  return acik;
}
const TURLER = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", mjs: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8", json: "application/json; charset=utf-8", wasm: "application/wasm", woff2: "font/woff2",
  png: "image/png", jpg: "image/jpeg", svg: "image/svg+xml", txt: "text/plain; charset=utf-8", mp3: "audio/mpeg" };
const tur = (yol) => TURLER[(yol.split(".").pop() || "").toLowerCase()] || "application/octet-stream";

class KilitHatasi extends Error {}
async function agdanAc(yol) { // kilitli dosyayı ağdan alıp açar; açık bir Response döner
  const a = await anahtar();
  if (!a) throw new KilitHatasi("anahtar yok");
  const r = await fetch(new URL("d/" + (await gizliAd(a, yol)), KOK), { cache: "no-cache" });
  if (!r.ok) throw new KilitHatasi(`${yol}: ${r.status}`);
  const acik = await kilidiAc(a, yol, await r.arrayBuffer());
  return new Response(acik, { status: 200, headers: { "Content-Type": tur(yol), "Content-Length": String(acik.length) } });
}

// ---------------------------------------------------------------- dizin (kilitli): dosya listeleri ve ayarlar
let dizinSozu = null;
function dizin() {
  if (!dizinSozu) {
    dizinSozu = (async () => {
      const c = await caches.open(KABUK);
      let r = await c.match("__dizin__.json");
      if (!r) { r = await agdanAc("__dizin__.json"); await c.put("__dizin__.json", r.clone()); }
      const d = await r.json();
      d.otomatikSes = d.ayar && d.ayar.otomatikSes ? new RegExp(d.ayar.otomatikSes) : /$^/;
      d.namazFoto = d.ayar && d.ayar.namazFoto ? new RegExp(d.ayar.namazFoto) : /$^/;
      return d;
    })().catch((h) => { dizinSozu = null; throw h; });
  }
  return dizinSozu;
}
const veriOnbellek = async () => "mektep-veri-" + ((await dizin().catch(() => null)) || {}).veriOzet;

// ---------------------------------------------------------------- yollar
// Açık (kilitsiz) dosyalar: giriş sayfası, bu dosya, uygulama adı ve simgeler, kilit bilgisi, gzip yardımcı kütüphanesi
function yolu(url) {
  const u = new URL(url);
  if (u.origin !== KOK.origin || !u.pathname.startsWith(KOK.pathname)) return null;
  return decodeURIComponent(u.pathname.slice(KOK.pathname.length));
}
const acikMi = (yol) => yol === "" || yol === "sw.js" || yol === "kilit.json" || yol === "fflate.js" || yol === "manifest.webmanifest"
  || yol.startsWith("ikon/") || yol.startsWith("d/");

// kilit bilgisi (herkese açık): anahtarın kimliği. Şifre değişince kimlik değişir ve telefon yeniden şifre ister.
async function guncelKimlik(sure) { // kimlik | null (internet yok ya da yavaş)
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), sure);
  try { const r = await fetch(new URL("kilit.json", KOK), { cache: "no-store", signal: ac.signal }); return r.ok ? (await r.json()).kimlik : null; }
  catch (h) { return null; }
  finally { clearTimeout(t); }
}

// ---------------------------------------------------------------- önbellek
async function kabukEksik() {
  const d = await dizin().catch(() => null);
  if (!d) return true;
  const c = await caches.open(KABUK);
  for (const f of d.kabuk.concat(d.acik)) if (!(await c.match(f))) return true;
  return false;
}
async function eskileriSil() {
  const veri = await veriOnbellek();
  for (const ad of await caches.keys()) {
    if ((ad.startsWith("mektep-kabuk-") && ad !== KABUK) || (ad.startsWith("mektep-veri-") && ad !== veri)) await caches.delete(ad);
  }
}
let tamamlama = null;
function kabukTamamla() { // yeni sürümün dosyalarını 6'lı paralel indirip açar; hepsi inince eski sürümü siler
  if (!tamamlama) {
    tamamlama = (async () => {
      const d = await dizin(), c = await caches.open(KABUK);
      for (const f of d.acik) if (!(await c.match(f))) { const r = await fetch(new URL(f, KOK), { cache: "no-cache" }); if (!r.ok) throw new Error(f); await c.put(f, r); }
      const eksikler = [];
      for (const f of d.kabuk) if (!(await c.match(f))) eksikler.push(f);
      for (let i = 0; i < eksikler.length; i += 6) {
        await Promise.all(eksikler.slice(i, i + 6).map(async (f) => c.put(f, await agdanAc(f))));
      }
      await eskileriSil();
    })().catch(() => {}).finally(() => { tamamlama = null; });
  }
  return tamamlama;
}
function uzat(e, soz) { try { e.waitUntil(soz); } catch (h) { soz.catch(() => {}); } }

self.addEventListener("install", (e) => {
  e.waitUntil((async () => {
    // Anahtar varsa yeni sürüm hemen hazırlanır; yoksa (ilk açılış ya da şifre değişmiş) girişten sonra hazırlanır.
    if (await anahtar()) await kabukTamamla();
    await self.skipWaiting();
  })());
});
self.addEventListener("activate", (e) => {
  e.waitUntil((async () => { if (!(await kabukEksik())) await eskileriSil(); await self.clients.claim(); })());
});
self.addEventListener("message", (e) => {
  if (e.data === "anahtar-degisti") { anahtarSozu = null; dizinSozu = null; adlar.clear(); uzat(e, kabukTamamla()); }
  if (e.data === "veri-listesi") {
    uzat(e, dizin().then(async (d) => e.source.postMessage({ tip: "veri-listesi", liste: d.veri, surum: await veriOnbellek() })).catch(() => {}));
  }
});

// ---------------------------------------------------------------- sayfa (gezinme)
async function girisSayfasi(istek) { // herkese açık giriş sayfası (ağdan; yoksa saklı kopya)
  try { const r = await fetch(new URL("./", KOK), { cache: "no-cache" }); if (r.ok) return r; } catch (h) { /* */ }
  return (await caches.match(new URL("./", KOK).href, { ignoreSearch: true })) || fetch(istek);
}
async function sayfaYaniti(e) {
  const a = await anahtar();
  const kimlik = await guncelKimlik(1500);
  // anahtar yok ya da şifre değişmiş (internet varken anlaşılır): giriş sayfası
  if (!a || (kimlik && kimlik !== a.kimlik)) return girisSayfasi(e.request);
  const c = await caches.open(KABUK);
  if (kimlik && (await kabukEksik())) { // yeni sürüm eksik: sayfayı ağdan aç, eksikleri arkadan indir
    uzat(e, kabukTamamla());
    try { const r = await agdanAc("index.html"); uzat(e, c.put("index.html", r.clone())); return r; } catch (h) { /* */ }
  }
  const k = (await c.match("index.html")) || (await caches.match("index.html"));
  if (k) return k;
  try { const r = await agdanAc("index.html"); uzat(e, c.put("index.html", r.clone())); return r; }
  catch (h) { return girisSayfasi(e.request); }
}

// ---------------------------------------------------------------- sesler ve fotoğraflar (başka sitelerden)
async function aralikliYanit(yanit, aralik) {
  if (yanit.type === "opaque" || !aralik) return yanit;
  const m = /bytes=(\d*)-(\d*)/.exec(aralik);
  const blob = await yanit.blob();
  const boyut = blob.size;
  let bas = 0, son = boyut - 1;
  if (m && m[1]) { bas = +m[1]; if (m[2]) son = Math.min(+m[2], boyut - 1); }
  else if (m && m[2]) bas = Math.max(0, boyut - +m[2]);
  if (bas >= boyut) return new Response(null, { status: 416, headers: { "Content-Range": `bytes */${boyut}` } });
  return new Response(blob.slice(bas, son + 1), {
    status: 206,
    headers: { "Content-Type": yanit.headers.get("Content-Type") || "audio/mpeg", "Content-Range": `bytes ${bas}-${son}/${boyut}`,
      "Content-Length": String(son - bas + 1), "Accept-Ranges": "bytes" },
  });
}
async function sesYaniti(e) {
  const istek = e.request, url = istek.url;
  const c = await caches.open(SES);
  const kayit = await c.match(url, { ignoreVary: true, ignoreSearch: false });
  if (kayit) return aralikliYanit(kayit, istek.headers.get("range"));
  const yanit = await fetch(istek);
  const d = await dizin().catch(() => null);
  if (d && d.otomatikSes.test(url)) uzat(e, fetch(url, { mode: "cors" }).then((r) => (r.ok ? c.put(url, r) : null)).catch(() => null));
  return yanit;
}
async function fotoYaniti(e) {
  const istek = e.request, d = await dizin().catch(() => null);
  if (!d || !d.namazFoto.test(istek.url)) return fetch(istek);
  const c = await caches.open(FOTO), v = await c.match(istek.url);
  if (v) return v;
  const r = await fetch(istek);
  if (r.ok || r.type === "opaque") c.put(istek.url, r.clone()).catch(() => {});
  return r;
}

// ---------------------------------------------------------------- uygulama dosyaları
async function dosyaYaniti(e, yol) {
  const veri = yol.startsWith("veri/"), model = yol.startsWith("lib/transformers/");
  const adlar = veri ? (yol.startsWith("veri/hadis/") ? [HADIS, await veriOnbellek()] : [await veriOnbellek()]) : model ? [MODEL] : [KABUK];
  for (const ad of adlar) { const k = await (await caches.open(ad)).match(yol); if (k) return k; }
  try {
    const r = await agdanAc(yol), kopya = r.clone(); // kopya hemen alınmalı: sayfa yanıtı okuyunca gövde tükenir
    uzat(e, caches.open(adlar[adlar.length - 1]).then((c) => c.put(yol, kopya)));
    return r;
  } catch (h) {
    const eski = await caches.match(yol); // şifre değişmiş ya da internet yok: eski sürümün açılmış kopyası
    if (eski) return eski;
    return new Response(h instanceof KilitHatasi ? "Mektep: giriş gerekli." : "Mektep: internet yok.", { status: h instanceof KilitHatasi ? 401 : 503, headers: { "Content-Type": "text/plain; charset=utf-8" } });
  }
}

self.addEventListener("fetch", (e) => {
  const istek = e.request;
  if (istek.method !== "GET") return;
  const u = new URL(istek.url);
  if (u.origin !== KOK.origin) {
    if (/\.(mp3|m4a|ogg|wav)$/i.test(u.pathname)) e.respondWith(sesYaniti(e));
    else if (istek.destination === "image") e.respondWith(fotoYaniti(e));
    return;
  }
  const yol = yolu(istek.url);
  if (yol === null) return;
  if (istek.mode === "navigate") { e.respondWith(sayfaYaniti(e)); return; }
  if (acikMi(yol)) {
    if (yol === "" || yol === "sw.js" || yol === "kilit.json" || yol.startsWith("d/")) return; // her zaman ağdan
    e.respondWith((async () => (await (await caches.open(KABUK)).match(yol)) || fetch(istek))());
    return;
  }
  e.respondWith(dosyaYaniti(e, yol));
});
