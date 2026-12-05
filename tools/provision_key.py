#!/usr/bin/env python3
"""Bluetooth update keys for Kinetik boards (Core.ST.W5).

A board accepts a firmware update over Bluetooth only from someone holding its
128-bit update key. The key lives in flash page 124 (0x080F8000) and is written
over SWD, so this needs a CoreProbe and probe-rs. The web page then needs the
key file once (Firmware update > Load key file).

  provision_key.py read  [--out keys/]        save the key a docked board already has
  provision_key.py new   [--out keys/]        give the docked board a fresh random key
  provision_key.py from-dump FILE.bin         extract the key from a 1 MB flash dump

Key files are secrets: keys/ is gitignored. Send them privately, one per board.
Writing a key erases page 124 (key + install log), which is what the protocol
asks for on an SWD reflash; nothing else in flash changes.
Format: tiles docs/ble-update-protocol.md section 7.2.
"""
import argparse, binascii, json, os, secrets, struct, subprocess, sys, tempfile, zlib

CHIP = "STM32WBA55CG"
KEY_ADDR = 0x080F8000
MAGIC = 0x314B5553  # "SUK1"


def record(key_id: int, key: bytes) -> bytes:
    head = struct.pack("<II", MAGIC, key_id)
    crc = zlib.crc32(head + key) & 0xFFFFFFFF
    return head + struct.pack("<II", crc, 0xFFFFFFFF) + key


def parse(rec: bytes):
    magic, key_id, crc = struct.unpack_from("<III", rec)
    key = rec[16:32]
    if magic != MAGIC or key_id in (0, 0xFFFFFFFF) or zlib.crc32(rec[:8] + key) & 0xFFFFFFFF != crc:
        return None
    return key_id, key


def probe(*args, capture=False):
    cmd = ["probe-rs", *args, "--chip", CHIP]
    r = subprocess.run(cmd, capture_output=capture, text=True)
    if r.returncode:
        sys.exit(f"probe-rs failed: {' '.join(cmd)}\n{r.stderr if capture else ''}")
    return r.stdout


def read_board() -> bytes:
    out = probe("read", "b8", hex(KEY_ADDR), "32", capture=True)
    return bytes(int(x, 16) for x in out.split())


def save(out_dir, key_id, key, board):
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.normpath(os.path.join(out_dir, f"{board or format(key_id, '08x')}.key.json"))
    with open(path, "w") as f:
        json.dump({"board": board, "key_id": format(key_id, "08x"), "key": key.hex()}, f, indent=2)
        f.write("\n")
    os.chmod(path, 0o600)
    print(f"key {key_id:08x} -> {path}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["read", "new", "from-dump"])
    ap.add_argument("dump", nargs="?")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "keys"))
    ap.add_argument("--board", default="", help="label for the key file, e.g. Kinetik-6463 (the name the board advertises)")
    ap.add_argument("--force", action="store_true", help="with new: replace a valid key the board already has")
    a = ap.parse_args()

    if a.cmd == "from-dump":
        data = open(a.dump, "rb").read()
        got = parse(data[KEY_ADDR - 0x08000000:][:32])
        if not got:
            sys.exit("no valid key record in that dump")
        save(a.out, *got, a.board)
        return

    current = parse(read_board())
    if a.cmd == "read":
        if not current:
            sys.exit("this board has no update key; run: provision_key.py new")
        save(a.out, *current, a.board)
        return

    if current and not a.force:
        sys.exit(f"this board already has key {current[0]:08x}; use 'read' to save it, or --force to replace it")
    key_id = secrets.randbits(32)
    while key_id in (0, 0xFFFFFFFF):
        key_id = secrets.randbits(32)
    key = secrets.token_bytes(16)
    rec = record(key_id, key)
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(rec)
    try:
        probe("download", "--binary-format", "bin", "--base-address", hex(KEY_ADDR), f.name)
    finally:
        os.unlink(f.name)
    if parse(read_board()) != (key_id, key):
        sys.exit("the key did not read back; nothing saved. Try again.")
    save(a.out, key_id, key, a.board)
    probe("reset")


if __name__ == "__main__":
    main()
