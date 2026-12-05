/*
 * Kinetik firmware update over Bluetooth (Core.ST.W5).
 *
 * Implements the host side of the Tiles BLE update protocol:
 * https://github.com/bergsonnelabs/tiles/blob/main/docs/ble-update-protocol.md
 *
 * Every Core.ST.W5 build with BLE on carries the update service (0x5C00 /
 * 0x5C02). The board only accepts an image from someone holding its 128-bit
 * update key, which is written to flash page 124 once over SWD
 * (tools/provision_key.py). The key never goes over the radio: the page proves
 * it holds it with AES-CMAC tags bound to a fresh nonce per connection.
 *
 * Works in a browser (window.KinetikOTA) and in Node 20+ for tests
 * (module.exports), using only Web Crypto.
 */
(function (root) {
"use strict";

const UUID = id => `0000${id.toString(16).padStart(4, "0")}-8e22-4541-9d4c-21edae82ed19`;
const LINK_SVC = UUID(0x5c00), UPDATE_CHAR = UUID(0x5c02);
const PACKET = 180, CHUNK = 2048, PAGE = 8192, DEV_ID = 0x492;
const FLASH = 0x08000000, IMAGE_MAX = 0x080F8000 - FLASH;   /* images end below page 124 */
const T = { reply: 3000, queryEvery: 250, queryFor: 2000, settle: 300, reboot: 1500, copyPerPage: 64,
            reconnectFor: 25000, reconnectEvery: 1500 };
const enc = new TextEncoder();
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ---------- bytes ---------- */
const CRC_TABLE = (() => { const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t; })();
function crc32(b, crc = 0) { crc = ~crc >>> 0; for (let i = 0; i < b.length; i++) crc = CRC_TABLE[(crc ^ b[i]) & 0xff] ^ (crc >>> 8); return ~crc >>> 0; }
function le32(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, true); return b; }
function cat(...parts) { const o = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; }
function hex(b) { return [...b].map(x => x.toString(16).padStart(2, "0")).join(""); }
function unhex(s) { s = s.replace(/[\s:]/g, ""); if (!/^([0-9a-fA-F]{2})*$/.test(s)) throw new Error("not hex"); return new Uint8Array(s.match(/../g)?.map(x => parseInt(x, 16)) || []); }
function eq(a, b) { if (a.length !== b.length) return false; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; }

/* ---------- AES-CMAC (RFC 4493) from AES-CBC with a zero IV ---------- */
const subtle = () => (root.crypto || globalThis.crypto).subtle;
async function importKey(raw) {
  if (raw.length !== 16) throw new Error("an update key is 16 bytes (32 hex digits)");
  return subtle().importKey("raw", new Uint8Array(raw), { name: "AES-CBC" }, false, ["encrypt"]);
}
async function cbc(key, data) { return new Uint8Array(await subtle().encrypt({ name: "AES-CBC", iv: new Uint8Array(16) }, key, data)); }
function dbl(b) { const o = new Uint8Array(16); let c = 0;
  for (let i = 15; i >= 0; i--) { o[i] = ((b[i] << 1) | c) & 0xff; c = b[i] >>> 7; }
  if (b[0] & 0x80) o[15] ^= 0x87; return o; }
async function cmac(key, msg) {
  if (msg instanceof Uint8Array === false) msg = new Uint8Array(msg);
  const L = (await cbc(key, new Uint8Array(16))).subarray(0, 16);
  const k1 = dbl(L), k2 = dbl(k1);
  const n = Math.max(1, Math.ceil(msg.length / 16)), whole = msg.length > 0 && msg.length % 16 === 0;
  const m = new Uint8Array(n * 16); m.set(msg);
  if (!whole) m[msg.length] = 0x80;
  const sub = whole ? k1 : k2, last = (n - 1) * 16;
  for (let i = 0; i < 16; i++) m[last + i] ^= sub[i];
  return (await cbc(key, m)).slice(last, last + 16);     /* drop Web Crypto's padding block */
}
const LABEL = { A: enc.encode("SUA1"), I: enc.encode("SUI1"), E: enc.encode("SUE1"), R: enc.encode("SUR1") };

/* ---------- images ---------- */
/* An ELF from the firmware build becomes the same bytes as `objcopy -O binary`:
 * every loadable segment placed at its load address from 0x08000000, gaps zero. */
function elfToBin(buf) {
  const b = new Uint8Array(buf), v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (v.getUint32(0) !== 0x7f454c46) return null;                   /* not an ELF */
  if (b[4] !== 1 || b[5] !== 1) throw new Error("expected a 32-bit little-endian ELF (an Arm Cortex-M build)");
  if (v.getUint16(18, true) !== 40) throw new Error("this ELF is not for Arm");
  const phoff = v.getUint32(28, true), phsz = v.getUint16(42, true), phn = v.getUint16(44, true);
  const segs = [];
  for (let i = 0; i < phn; i++) {
    const o = phoff + i * phsz;
    if (v.getUint32(o, true) !== 1) continue;                        /* PT_LOAD */
    const off = v.getUint32(o + 4, true), paddr = v.getUint32(o + 12, true), fsz = v.getUint32(o + 16, true);
    if (!fsz) continue;
    if (paddr < FLASH || paddr + fsz > FLASH + IMAGE_MAX) continue;  /* RAM-only, or the reserved pages */
    segs.push({ at: paddr - FLASH, data: b.subarray(off, off + fsz) });
  }
  if (!segs.length) throw new Error("this ELF has nothing to put in flash");
  const end = Math.max(...segs.map(s => s.at + s.data.length));
  const out = new Uint8Array(end);
  for (const s of segs) out.set(s.data, s.at);
  return out;
}
/* What can be said about an image before sending it. Throws on anything the
 * board would refuse; returns notes otherwise. */
function checkImage(img, ready) {
  if (img.length < 64) throw new Error("the file is too small to be a firmware image");
  if (img.length > IMAGE_MAX) throw new Error(`the image is ${img.length} bytes; a Core.ST.W5 image must end below page 124 (${IMAGE_MAX} bytes)`);
  if (ready && img.length > ready.limit) throw new Error(`the image is ${img.length} bytes; this board takes at most ${ready.limit} right now`);
  const v = new DataView(img.buffer, img.byteOffset, img.byteLength), sp = v.getUint32(0, true), rv = v.getUint32(4, true);
  if (!(sp > 0x20000000 && sp <= 0x20020000 && sp % 4 === 0))
    throw new Error("this is not a Core.ST.W5 image (its first word is not a stack pointer in the chip's RAM). Pick the .bin or .elf from firmware/kinetik/build.");
  if (!(rv & 1) || rv - 1 < FLASH || rv - 1 >= FLASH + img.length) throw new Error("this image's reset vector points outside it: not a Core.ST.W5 build");
  const notes = [];
  /* A build without BLE installs, but the next update would need a CoreProbe. */
  const svc = unhex("19ed82aeed214c9d4145228e005c0000");
  if (!findBytes(img, svc)) notes.push("This build does not seem to contain the Bluetooth update service. If BLE is off in it, the next update needs a CoreProbe.");
  return notes;
}
function findBytes(h, n) { outer: for (let i = 0; i + n.length <= h.length; i++) { for (let j = 0; j < n.length; j++) if (h[i + j] !== n[j]) continue outer; return true; } return false; }

/* Delta plan (protocol §3.1): unchanged 2 KB chunks become S runs that close at
 * every 8 KB page boundary, so unchanged pages are kept in place. */
function plan(img, base) {
  const frames = []; let run = null;
  const flush = () => { if (run) { frames.push(run); run = null; } };
  for (let off = 0; off < img.length; off += CHUNK) {
    const end = Math.min(off + CHUNK, img.length);
    const same = base && end <= base.length && eq(img.subarray(off, end), base.subarray(off, end));
    if (same) {
      if (!run) run = { type: "S", off, len: 0 };
      run.len += end - off;
      if ((off + CHUNK) % PAGE === 0) flush();
    } else { flush(); frames.push({ type: "D", off, len: end - off }); }
  }
  flush();
  return frames;
}

/* ---------- frames and replies ---------- */
function frame(type, arg0 = 0, arg1 = 0, payload = new Uint8Array(0)) {
  const f = new Uint8Array(16 + payload.length), v = new DataView(f.buffer);
  f[0] = 0x53; f[1] = 0x55; f[2] = type.charCodeAt(0);
  v.setUint16(4, payload.length, true); v.setUint32(8, arg0 >>> 0, true); v.setUint32(12, arg1 >>> 0, true);
  f.set(payload, 16);
  return f;
}
function parseReady(line) {
  const t = line.trim().split(/\s+/);
  if (t[0] !== "SU" || t[1] !== "READY") return null;
  const di = t.indexOf("delta");
  return { version: +t[2], devId: parseInt(t[3], 16), flashKB: +t[4], chunk: +t[5], limit: +t[7],
           hasKey: t[8] === "1", keyId: parseInt(t[9] || "0", 16) >>> 0, crc: parseInt(t[10] || "0", 16) >>> 0,
           delta: di > 0 && t[di + 1] === "1" };
}
const ERRORS = {
  1: "the board rejected a frame's length (a bug in this page)", 2: "the image is for a different chip",
  3: "the image does not fit on this board", 4: "the image does not start with a Core.ST.W5 vector table",
  5: "the board could not write its flash", 8: "the received image failed its CRC check",
  10: "this board has no update key yet. Flash it once with a CoreProbe and provision a key (tools/provision_key.py)",
  11: "the update key is wrong for this board", 13: "the image tag did not match (wrong key, or the board is not running the image this delta was made from)",
  14: "the board's random number generator failed; try again",
};
class Refused extends Error { constructor(code, line) { super(ERRORS[code] || line); this.code = code; this.line = line; } }
function check(line, want) {
  if (line == null) throw Object.assign(new Error("no reply from the board"), { timeout: true });
  const m = /^SU ERR (\d+)/.exec(line);
  if (m) throw new Refused(+m[1], line);
  if (!line.startsWith(want)) throw new Error(`unexpected reply: ${line}`);
  return line;
}

/* A line-oriented link over the Studio Update characteristic. Subscribes before
 * the first write (protocol §1). */
async function openLink(server) {
  let ch;
  try { ch = await (await server.getPrimaryService(LINK_SVC)).getCharacteristic(UPDATE_CHAR); }
  catch (e) { throw new Error("this board's firmware has no Bluetooth update service (BLE off in the build, or too old). Flash once with a CoreProbe."); }
  const dec = new TextDecoder(), lines = []; let partial = "", wake = null;
  const poke = () => { const w = wake; wake = null; if (w) w(); };
  const onValue = e => {
    const v = e.target.value;
    partial += dec.decode(new Uint8Array(v.buffer, v.byteOffset, v.byteLength));
    let nl; while ((nl = partial.indexOf("\n")) >= 0) { const l = partial.slice(0, nl).replace(/\r$/, ""); partial = partial.slice(nl + 1); if (l) lines.push(l); }
    poke();
  };
  const dev = server.device;
  ch.addEventListener("characteristicvaluechanged", onValue);
  dev.addEventListener("gattserverdisconnected", poke);
  await ch.startNotifications();
  return {
    get connected() { return server.connected; },
    async send(f) {
      for (let i = 0; i < f.length; i += PACKET) {
        if (!server.connected) throw Object.assign(new Error("the link dropped"), { dropped: true });
        const pkt = f.slice(i, i + PACKET);
        if (api.withResponse) await ch.writeValueWithResponse(pkt); else await ch.writeValueWithoutResponse(pkt);
      }
    },
    async line(ms = T.reply) {
      const until = Date.now() + ms;
      for (;;) {
        if (lines.length) return lines.shift();
        if (!server.connected) return null;
        const left = until - Date.now(); if (left <= 0) return null;
        await new Promise(r => { const t = setTimeout(r, left); wake = () => { clearTimeout(t); r(); }; });
      }
    },
    async drain(ms) { await sleep(ms); lines.length = 0; },
    close() {
      ch.removeEventListener("characteristicvaluechanged", onValue);
      dev.removeEventListener("gattserverdisconnected", poke);
      if (server.connected) ch.stopNotifications().catch(() => {});
    },
  };
}

async function query(link) {
  const until = Date.now() + T.queryFor;
  while (Date.now() < until) {
    await link.send(frame("Q"));
    for (;;) {
      const l = await link.line(T.queryEvery);
      if (l == null) break;
      const r = parseReady(l); if (r) return r;
    }
  }
  throw new Error("the board did not answer the update query");
}
async function authenticate(link, key) {
  await link.send(frame("C"));
  let l; while ((l = await link.line()) != null && l.startsWith("SU READY")) {}
  const nonce = unhex(check(l, "SU NONCE").split(/\s+/)[2]);
  await link.send(frame("A", 0, 0, await cmac(key, cat(LABEL.A, nonce))));
  check(await link.line(), "SU OK A");
  return nonce;
}
async function begin(link, size, crc) {
  await link.send(frame("B", size, crc, le32(DEV_ID)));
  return +check(await link.line(), "SU OK B").split(/\s+/)[3];
}

/* Connect (or reconnect) a known device and open its update link. */
async function connect(device, forMs = T.reconnectFor) {
  const until = Date.now() + forMs; let last;
  while (Date.now() < until) {
    try {
      const server = device.gatt.connected ? device.gatt : await Promise.race([device.gatt.connect(),
        sleep(8000).then(() => { throw new Error("connect timed out"); })]);
      return { server, link: await openLink(server) };
    } catch (e) { last = e; await sleep(T.reconnectEvery); }
  }
  throw last || new Error("could not reconnect");
}

/*
 * Install `image` on `device` (a BluetoothDevice, connected or not).
 *   key:   CryptoKey from importKey(), the board's update key
 *   baseFor(crc): the .bin the board runs now (by its CRC-32), if known: enables a delta update
 *   onProgress(fraction, text), onPhase("check"|"send"|"install"|"verify", info), log(text)
 *   signal: an AbortSignal; aborting stops the transfer (the board keeps its current program)
 * Resolves { crc, delta, bytesSent, ms } once the board runs the new image.
 */
async function install({ device, image, keyFor, baseFor = async () => null, onProgress = () => {}, onPhase = () => {}, log = () => {}, signal }) {
  const t0 = Date.now(), size = image.length, crc = crc32(image);
  onPhase("check");
  let { link } = await connect(device, 10000);
  try {
    const ready = await query(link);
    log(`board: protocol ${ready.version}, key ${ready.hasKey ? ready.keyId.toString(16) : "none"}, running ${ready.crc.toString(16)}, limit ${ready.limit} B`);
    if (ready.version !== 3) throw new Error(`unexpected update protocol ${ready.version} (this page speaks 3)`);
    if ((ready.devId & 0xfff) !== DEV_ID) throw new Error(`this board is not a Core.ST.W5 (DEV_ID ${ready.devId.toString(16)})`);
    if (!ready.hasKey) throw new Refused(10, "no key");
    checkImage(image, ready);
    if (ready.crc === crc) { onProgress(1, "Already running this image"); return { crc, delta: false, bytesSent: 0, ms: Date.now() - t0, already: true }; }
    const key = await keyFor(ready.keyId);
    if (!key) throw new Error(`no update key for this board (key id ${ready.keyId.toString(16)}). Load its key file first.`);

    const base = ready.delta ? await baseFor(ready.crc) : null;
    const useDelta = !!(base && crc32(base) === ready.crc);
    let frames = plan(image, useDelta ? base : null);
    const tag = await cmac(key, cat(LABEL.I, le32(size), le32(crc), image));
    let nonce = await authenticate(link, key);
    let next = await begin(link, size, crc);
    let bytesSent = 0, attempts = 0;
    const sent = frames.filter(f => f.type === "D").reduce((n, f) => n + f.len, 0);
    onPhase("send", { delta: useDelta, toSend: sent, size });
    log(useDelta ? `delta update: ${frames.length} frames, ${sent} of ${size} bytes to send` : `full update: ${frames.length} frames, ${size} bytes`);

    const send = f => f.type === "D" ? link.send(frame("D", f.off, crc32(image.subarray(f.off, f.off + f.len)), image.subarray(f.off, f.off + f.len)))
                                     : link.send(frame("S", f.off, f.len));
    while (next < size) {
      let i = frames.findIndex(f => f.off === next);
      if (i < 0) { frames = frames.filter(f => f.off < next).concat(plan(image.subarray(0), null).filter(f => f.off >= next)); i = frames.findIndex(f => f.off === next); }
      try {
        /* window of two: frame n+1 goes out before frame n's OK (protocol §2) */
        let inflight = [];
        for (; i < frames.length || inflight.length; ) {
          if (signal && signal.aborted) {
            try { await link.send(frame("X")); } catch (e) {}
            throw Object.assign(new Error("Stopped. The board keeps running its current firmware."), { stopped: true });
          }
          while (inflight.length < 2 && i < frames.length) { await send(frames[i]); inflight.push(frames[i++]); }
          const f = inflight.shift();
          const l = check(await link.line(), `SU OK ${f.type}`);
          next = +l.split(/\s+/)[3];
          if (f.type === "D") bytesSent += f.len;
          onProgress(next / size, `${Math.round(next / 1024)} of ${Math.round(size / 1024)} KB`);
        }
      } catch (e) {
        if (e.stopped || ++attempts > 6) throw e;
        if (e instanceof Refused && ![6, 7, 9, 12].includes(e.code)) {
          if (e.code === 5 && attempts <= 1) { next = await begin(link, size, crc); continue; }
          throw e;
        }
        log(`recovering: ${e.message}`);
        if (!link.connected) { link.close(); ({ link } = await connect(device)); await query(link); nonce = await authenticate(link, key); }
        else await link.drain(T.settle);
        if (e instanceof Refused && e.code === 12) nonce = await authenticate(link, key);
        next = await begin(link, size, crc);
      }
    }
    await link.send(frame("E", 0, 0, await cmac(key, cat(LABEL.E, nonce, tag))));
    try { check(await link.line(), "SU DONE"); }
    catch (e) { if (e instanceof Refused && useDelta && (e.code === 13 || e.code === 8)) throw Object.assign(e, { retryFull: true }); throw e; }
    onProgress(1, "Installing …");
    onPhase("install");
    log(`sent; the board is installing (${Math.round((Date.now() - t0) / 100) / 10} s so far)`);
    link.close();
    await sleep(T.reboot + Math.ceil(size / PAGE) * T.copyPerPage);
    /* the new program may have a different GATT table, and the first link after
     * the reboot can be stale (no replies): drop it and connect again */
    onPhase("verify");
    let after = null;
    for (let tries = 0; !after; tries++) {
      try { ({ link } = await connect(device)); after = await query(link); }
      catch (e) {
        link.close(); if (device.gatt.connected) device.gatt.disconnect();
        /* SU DONE means the board committed the install; only the confirmation failed */
        if (tries >= 2) { log("installed, but the board did not confirm over Bluetooth: reconnect to check"); return { crc, delta: useDelta, bytesSent, ms: Date.now() - t0, unconfirmed: true }; }
        log("reconnecting …"); await sleep(T.reconnectEvery);
      }
    }
    if (after.crc !== crc) throw new Error(`the board came back running ${after.crc.toString(16)}, not the new image ${crc.toString(16)}`);
    return { crc, delta: useDelta, bytesSent, ms: Date.now() - t0 };
  } finally { link.close(); }
}

/* Restart the board's program (nothing flashed), protocol §3.2. */
async function reset(device, keyFor) {
  const { link } = await connect(device, 10000);
  try {
    const ready = await query(link);
    if (!ready.hasKey) throw new Refused(10, "no key");
    const key = await keyFor(ready.keyId);
    if (!key) throw new Error(`no update key for key id ${ready.keyId.toString(16)}`);
    const nonce = await authenticate(link, key);
    await link.send(frame("R", 0, 0, await cmac(key, cat(LABEL.R, nonce))));
    const l = await link.line(2000);
    if (l != null) check(l, "SU OK R");
  } finally { link.close(); }
}

/* ---------- key file ----------
 * {"key_id": "2f614b6e", "key": "<32 hex digits>", "board": "Kinetik-6463"}
 * key_id is the board's handle for the key (READY reports it). */
function parseKeyFile(text) {
  let o; try { o = JSON.parse(text); } catch (e) { throw new Error("a key file is JSON with key_id and key"); }
  const list = Array.isArray(o) ? o : o.keys || [o];
  return list.map(k => {
    const id = parseInt(String(k.key_id), 16) >>> 0, raw = unhex(String(k.key));
    if (!id || id === 0xffffffff || raw.length !== 16) throw new Error("bad key entry (key_id must be hex, key 32 hex digits)");
    return { id, raw, board: k.board || "" };
  });
}

/* ---------- browser storage (IndexedDB) ----------
 * Keys are stored as non-extractable CryptoKeys: the page can use them but
 * cannot read them back out. Installed images are kept by CRC, for deltas. */
function db() {
  return new Promise((res, rej) => { const r = indexedDB.open("kinetik-ota", 1);
    r.onupgradeneeded = () => { r.result.createObjectStore("keys"); r.result.createObjectStore("images"); };
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function store(name, mode, fn) {
  const d = await db();
  return new Promise((res, rej) => { const tx = d.transaction(name, mode), st = tx.objectStore(name); const r = fn(st);
    tx.oncomplete = () => res(r && r.result); tx.onerror = () => rej(tx.error); });
}
const keys = {
  async add(id, raw, board) { const key = await importKey(raw); await store("keys", "readwrite", s => s.put({ key, board, added: Date.now() }, id)); },
  async get(id) { const e = await store("keys", "readonly", s => s.get(id)); return e ? e.key : null; },
  async list() { const d = await db(); return new Promise(res => { const out = []; const c = d.transaction("keys").objectStore("keys").openCursor();
    c.onsuccess = () => { const k = c.result; if (k) { out.push({ id: k.key, board: k.value.board, added: k.value.added }); k.continue(); } else res(out); }; }); },
  async remove(id) { await store("keys", "readwrite", s => s.delete(id)); },
};
const images = {
  async put(img, name = "") { await store("images", "readwrite", s => s.put({ img, name, at: Date.now() }, crc32(img))); },
  async entry(crc) { const e = await store("images", "readonly", s => s.get(crc >>> 0)); return !e ? null : e instanceof Uint8Array ? { img: e, name: "", at: 0 } : e; },
  async get(crc) { const e = await images.entry(crc); return e ? e.img : null; },
};

/* What the board says about itself (READY), without changing anything. */
async function boardInfo(device) {
  const { link } = await connect(device, 10000);
  try { return await query(link); } finally { link.close(); }
}

const api = { withResponse: false, LINK_SVC, UPDATE_CHAR, crc32, cmac, importKey, elfToBin, checkImage, plan, frame, parseReady,
              install, reset, boardInfo, parseKeyFile, keys, images, hex, unhex, Refused };
if (typeof module !== "undefined" && module.exports) module.exports = api; else root.KinetikOTA = api;
})(typeof window !== "undefined" ? window : globalThis);
