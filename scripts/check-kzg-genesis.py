#!/usr/bin/env python3
"""Independent encoding cross-check. Run alongside the CLI's full authenticated import."""
import hashlib
import pathlib
import sys

POWERS = 2**25 + 3
TAU_G2 = 64 + (2 * 2**27 - 1) * 96 + 192
GENESIS = "e55238946be5f96453430210e724567437f7d4b7075fe538e0d5cedcf6f4ee18"
P = int("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", 16)
HALF = (P // 2).to_bytes(48, "big")


def compressed(point):
    width = len(point) // 2
    # In Fp2, c1 precedes c0 and decides the sign unless c1 is zero.
    y = point[width:width + 48]
    if width == 96 and y == bytes(48):
        y = point[-48:]
    return bytes([point[0] | (0xa0 if y > HALF else 0x80)]) + point[1:width]


def check(source, state):
    h = hashlib.sha256()
    h.update(b"\xc0" + bytes(47) + b"\xc0" + bytes(95))
    h.update(POWERS.to_bytes(8, "big"))
    with source.open("rb") as f:
        f.seek(64 + 96)  # The generator is implicit in gnark's encoding.
        left = POWERS - 1
        while left:
            count = min(left, 65536)
            block = f.read(96 * count)
            if len(block) != 96 * count:
                raise SystemExit("short G1 prefix")
            h.update(b"".join(compressed(block[i:i+96]) for i in range(0, len(block), 96)))
            left -= count
        f.seek(TAU_G2)
        h.update(compressed(f.read(192)))
    h.update(bytes(32))
    with state.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if h.hexdigest() != GENESIS or actual != GENESIS:
        raise SystemExit(f"mismatch: reconstructed={h.hexdigest()} state={actual} pin={GENESIS}")
    print("independent KZG genesis encoding matched", GENESIS)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: check-kzg-genesis.py challenge_19 kzg_0000.bin")
    check(*map(pathlib.Path, sys.argv[1:]))
