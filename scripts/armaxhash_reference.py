#!/usr/bin/env python3
"""Independent ArmaxHash reference implementation and vector checker.

This script recomputes ArmaxHash digests from the byte layout documented in
docs/CONSENSUS_AND_NETWORK.md section 2.1, without using the Go code, and
checks them against armaxhash/testdata/vectors.json.

ArmaxHash v2 needs only the Python standard library. ArmaxHash v1 also needs
Argon2id from the argon2-cffi package (pip install argon2-cffi); without it,
v1 vectors are reported as skipped. Use --require-v1 to fail instead.

Usage:
    python3 scripts/armaxhash_reference.py [--vectors PATH] [--require-v1]
    python3 scripts/armaxhash_reference.py --hash VERSION NETWORK_ID HEADER_HEX
"""

import argparse
import hashlib
import json
import pathlib
import sys

DEFAULT_VECTORS = pathlib.Path(__file__).resolve().parent.parent / "armaxhash" / "testdata" / "vectors.json"

MAX_HEADER_SIZE = 1 << 20


def _prefix(domain: bytes, version: int, network_id: str, header: bytes) -> bytes:
    net = network_id.encode("utf-8")
    if not 1 <= len(net) <= 255:
        raise ValueError("network ID must be 1..255 bytes")
    if not 1 <= len(header) <= MAX_HEADER_SIZE:
        raise ValueError("header must be 1..1048576 bytes")
    return domain + bytes([version, len(net)]) + net + header


def armaxhash_v2(network_id: str, header: bytes) -> bytes:
    """BLAKE2b-256(BLAKE2b-512("ARMX-POW-V2\\0" || 2 || len(net) || net || header))."""
    d1 = hashlib.blake2b(_prefix(b"ARMX-POW-V2\x00", 2, network_id, header), digest_size=64).digest()
    return hashlib.blake2b(d1, digest_size=32).digest()


def armaxhash_v1(network_id: str, header: bytes) -> bytes:
    """BLAKE2b-256(D[0:32] || Argon2id(D[0:32], salt=D[32:48], t=2, m=2048 KiB, p=1))."""
    from argon2.low_level import Type, hash_secret_raw  # optional dependency

    d = hashlib.blake2b(_prefix(b"ARMX-POW\x00", 1, network_id, header), digest_size=64).digest()
    prehash, salt = d[:32], d[32:48]
    a = hash_secret_raw(prehash, salt, time_cost=2, memory_cost=2048, parallelism=1, hash_len=32, type=Type.ID)
    return hashlib.blake2b(prehash + a, digest_size=32).digest()


def have_argon2() -> bool:
    try:
        import argon2.low_level  # noqa: F401
    except ImportError:
        return False
    return True


def check_vectors(path: pathlib.Path, require_v1: bool) -> int:
    vectors = json.loads(path.read_text(encoding="utf-8"))["vectors"]
    v1_available = have_argon2()
    if require_v1 and not v1_available:
        print("FAIL: --require-v1 given but argon2-cffi is not installed")
        return 1

    failures = skipped = passed = 0
    for vec in vectors:
        header = bytes.fromhex(vec["header_hex"])
        version = vec["version"]
        if version == 1 and not v1_available:
            skipped += 1
            print(f"SKIP {vec['name']} (argon2-cffi not installed)")
            continue
        if version == 1:
            got = armaxhash_v1(vec["network_id"], header).hex()
        elif version == 2:
            got = armaxhash_v2(vec["network_id"], header).hex()
        else:
            print(f"FAIL {vec['name']}: unknown version {version}")
            failures += 1
            continue
        if got != vec["digest_hex"]:
            failures += 1
            print(f"FAIL {vec['name']}\n  got:  {got}\n  want: {vec['digest_hex']}")
        else:
            passed += 1
            print(f"ok   {vec['name']}")

    print(f"{passed} passed, {failures} failed, {skipped} skipped")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--vectors", type=pathlib.Path, default=DEFAULT_VECTORS)
    parser.add_argument("--require-v1", action="store_true", help="fail if argon2-cffi is missing")
    parser.add_argument("--hash", nargs=3, metavar=("VERSION", "NETWORK_ID", "HEADER_HEX"),
                        help="print the digest of one header instead of checking vectors")
    args = parser.parse_args()

    if args.hash:
        version, network_id, header_hex = args.hash
        fn = {"1": armaxhash_v1, "2": armaxhash_v2}.get(version)
        if fn is None:
            parser.error("VERSION must be 1 or 2")
        print(fn(network_id, bytes.fromhex(header_hex)).hex())
        return 0
    return check_vectors(args.vectors, args.require_v1)


if __name__ == "__main__":
    sys.exit(main())
