#!/usr/bin/env python3
"""
Incream (英克瑞) MIFARE Classic elevator access card key derivation tool.

Reverse-engineered from two physical cards.  Confirmed working by:
  - Generating new cards that pass elevator authentication
  - Matching 麦田IC助手 output for the same UIDs

Algorithm:
  Key[0] = UID[0] ^ UID[2] ^ 0xFF
  Key[1] = (UID[1] + 0x42) & 0xFF
  Key[2] = (UID[0] + 0x37) & 0xFF
  Key[3] = (0x41 - UID[0]) & 0xFF
  Key[4] = UID[1] ^ 0x74
  Key[5] = (UID[2] + 0x45) & 0xFF

Sector 5 Block 0 data layout:
  [00 10 12 00]  header, fixed
  [42 XX 63 9C]  UID[3] + UID[2] + constant
  [?? ?? ?? ??]  floor data (see below)
  [00 00 00 00]  padding

Floor data formats (known):
  - Single destination: [01 1E 03 1F]  = bldg 1, floor 27F, type 03, max 28F
  - All-access:       [01 FF 02 FF 03 FF 04 FF]  = bldg 1-4 all floors
"""

import argparse
import struct
from pathlib import Path


def derive_key(uid: bytes) -> bytes:
    u0, u1, u2, u3 = uid
    return bytes([
        u0 ^ u2 ^ 0xFF,
        (u1 + 0x42) & 0xFF,
        (u0 + 0x37) & 0xFF,
        (0x41 - u0) & 0xFF,
        u1 ^ 0x74,
        (u2 + 0x45) & 0xFF,
    ])


def make_tongceng_block0(uid: bytes) -> bytes:
    return bytes([
        0x00, 0x10, 0x12, 0x00,
        0x42, uid[2], 0x63, 0x9C,
        0x01, 0xFF, 0x02, 0xFF,
        0x03, 0xFF, 0x04, 0xFF,
    ])


def make_single_floor_block0(uid: bytes, building: int, floor: int) -> bytes:
    return bytes([
        0x00, 0x10, 0x12, 0x00,
        0x42, uid[2], 0x63, 0x9C,
        building, floor, 0x03, 0x1F,
        0x00, 0x00, 0x00, 0x00,
    ])


def format_hex(data: bytes, sep: str = " ") -> str:
    return sep.join(f"{b:02X}" for b in data)


def format_dump_line(uid: bytes, key: bytes, label: str = "") -> str:
    bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
    return "{:30s} UID {}  BCC {:02X}  Key {}".format(
        label,
        format_hex(uid),
        bcc,
        format_hex(key),
    )


def generate_dump(template_path: str, uid: bytes, s5b0: bytes,
                  s5b2_byte7: int = 0x03) -> bytes:
    with open(template_path, "rb") as f:
        dump = bytearray(f.read())

    key = derive_key(uid)

    # Sector 0 block 0: UID + BCC
    dump[0:4] = uid
    dump[4] = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]

    # Sector 5 block 0: floor data
    dump[0x140:0x150] = s5b0

    # Sector 5 block 2 byte 7: 通层 flag
    dump[0x167] = s5b2_byte7

    # Sector 5 trailer: KeyA / KeyB
    dump[0x170:0x176] = key
    dump[0x17A:0x180] = key

    return bytes(dump)


def main():
    parser = argparse.ArgumentParser(
        description="Incream (英克瑞) elevator card key derivation tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # key command
    kp = sub.add_parser("key", help="Derive key from UID")
    kp.add_argument("uid", help="UID as hex (e.g. A1B2C342)")

    # dump command
    dp = sub.add_parser("dump", help="Generate a full card dump")
    dp.add_argument("uid", help="UID as hex (e.g. A1B2C342)")
    dp.add_argument("-t", "--template",
                    default=None,
                    help="Path to template .dump file")
    dp.add_argument("-o", "--output",
                    default=None,
                    help="Output file path")
    dp.add_argument("--floor", type=lambda s: int(s, 16), default=None,
                    help="Floor hex value (e.g. 1E = 27F)")
    dp.add_argument("--building", type=lambda s: int(s, 16), default=None,
                    help="Building number (e.g. 01 = 1栋)")
    dp.add_argument("--tongceng", action="store_true",
                    help="Generate all-access card (overrides --floor/--building)")

    args = parser.parse_args()

    if args.cmd == "key":
        uid = bytes.fromhex(args.uid)
        if len(uid) != 4:
            raise ValueError("UID must be 4 bytes (8 hex chars)")
        key = derive_key(uid)
        bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
        print(f"UID:        {format_hex(uid)}")
        print(f"BCC:        {bcc:02X}")
        print(f"KeyA/B:     {format_hex(key)}")

    elif args.cmd == "dump":
        uid = bytes.fromhex(args.uid)
        if len(uid) != 4:
            raise ValueError("UID must be 4 bytes (8 hex chars)")

        template = args.template
        if not template:
            script_dir = Path(__file__).parent
            template = str(script_dir / "template.dump")

        if not Path(template).exists():
            print(f"Error: template file not found at {template}")
            print("Provide a --template path to an existing .dump file")
            return

        if args.tongceng:
            s5b0 = make_tongceng_block0(uid)
        elif args.floor is not None and args.building is not None:
            s5b0 = make_single_floor_block0(uid, args.building, args.floor)
        else:
            print("Error: specify --tongceng or --building + --floor")
            return

        dump = generate_dump(template, uid, s5b0)

        out = args.output
        if not out:
            out = f"{uid.hex().lower()}.dump"
        with open(out, "wb") as f:
            f.write(dump)

        print(f"Wrote {len(dump)} bytes to {out}")
        key = derive_key(uid)
        print(f"UID:  {format_hex(uid)}")
        print(f"Key:  {format_hex(key)}")
        print(f"S5B0: {format_hex(s5b0)}")


if __name__ == "__main__":
    main()
