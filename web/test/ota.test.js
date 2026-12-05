/* node web/test/ota.test.js [firmware/kinetik/build]  (Node 20+) */
"use strict";
const assert = require("assert"), fs = require("fs"), path = require("path");
const O = require("../ota.js");
(async () => {
  const k = await O.importKey(O.unhex("2b7e151628aed2a6abf7158809cf4f3c"));
  assert.equal(O.hex(await O.cmac(k, new Uint8Array(0))), "bb1d6929e95937287fa37d129b756746");
  assert.equal(O.hex(await O.cmac(k, O.unhex("6bc1bee22e409f96e93d7e117393172a"))), "070a16b46b4d4144f79bdd9dd04a287c");
  assert.equal(O.hex(await O.cmac(k, O.unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411"))), "dfa66747de9ae63030ca32611497c827");
  /* protocol vectors (tiles docs/ble-update-protocol.md §5) */
  const K = await O.importKey(O.unhex("000102030405060708090a0b0c0d0e0f")), nonce = O.unhex("f0e1d2c3b4a5968778695a4b3c2d1e0f");
  const te = s => new TextEncoder().encode(s), cat = (...p) => Uint8Array.from(p.flatMap(x => [...x]));
  const le = n => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
  assert.equal(O.hex(await O.cmac(K, cat(te("SUA1"), nonce))), "9edcf74eaf564b287d7cfec175987d53");
  assert.equal(O.hex(await O.cmac(K, cat(te("SUR1"), nonce))), "e97afbbe9dd3959e92abec70f8758894");
  const img = Uint8Array.from({ length: 40 }, (_, i) => i);
  assert.equal(O.crc32(img), 0x0da62e3c);
  const tag = await O.cmac(K, cat(te("SUI1"), le(40), le(0x0da62e3c), img));
  assert.equal(O.hex(tag), "559931c85ad5df723ad703750da306c5");
  assert.equal(O.hex(await O.cmac(K, cat(te("SUE1"), nonce, tag))), "f18a6f9daccd1c7c5de8e5b106df0802");
  /* READY parsing */
  const r = O.parseReady("SU READY 3 492 1024 2048 0 507904 1 5a17c0de 8c1e33a7 delta 1");
  assert.deepEqual([r.devId, r.limit, r.hasKey, r.keyId, r.crc, r.delta], [0x492, 507904, true, 0x5a17c0de, 0x8c1e33a7, true]);
  /* delta plan: one changed chunk in page 1 */
  const a = new Uint8Array(30000).map((_, i) => i * 7), b = a.slice(); b[9000] ^= 1;
  const p = O.plan(b, a).map(f => `${f.type}${f.off}+${f.len}`).join(" ");
  assert.equal(p, "S0+8192 D8192+2048 S10240+6144 S16384+8192 S24576+5424");
  assert.equal(O.plan(b, null).length, Math.ceil(30000 / 2048));
  /* a real build, if given */
  const dir = process.argv[2];
  if (dir) {
    const bin = fs.readFileSync(path.join(dir, "kinetik.bin")), elf = fs.readFileSync(path.join(dir, "kinetik.elf"));
    const fromElf = O.elfToBin(elf);
    assert.equal(fromElf.length, bin.length, "ELF image length");
    assert.ok(Buffer.from(fromElf).equals(bin), "ELF image bytes");
    console.log("build:", bin.length, "bytes, crc", O.crc32(bin).toString(16), "notes:", O.checkImage(new Uint8Array(bin)));
  }
  console.log("ok");
})().catch(e => { console.error(e); process.exit(1); });
