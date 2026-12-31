#!/usr/bin/env python3
"""Verify historical scanner false positives against their exact public bytes.

No token values or vector content are emitted. A new/replaced ignore entry fails
this check. The secrets job fetches full history before running it.
"""
import hashlib
import re
import subprocess
from pathlib import Path

COMMIT = "26a7b56f2ecc769c51829f71a0ba1b3095dbde2b"
FIXTURE = "python/agit8or_connect/tests/test_qc_vectors.py"
CASES = {18: "keys.json", 20: "tokens.json"}


def historical_bytes(path: str) -> bytes:
    return subprocess.check_output(["git", "show", f"{COMMIT}:{path}"])


def verify() -> None:
    expected = {f"{COMMIT}:{FIXTURE}:generic-api-key:{line}" for line in CASES}
    entries = Path(".gitleaksignore").read_text(encoding="utf-8").splitlines()
    if len(entries) != len(expected) or set(entries) != expected:
        raise SystemExit("Unexpected secret-scanner ignore entry; review required")
    fixture = historical_bytes(FIXTURE).splitlines()
    for number, name in CASES.items():
        # Anchor the entry to its named public test-vector file, not a secret.
        match = re.fullmatch(
            rb"\s*'" + re.escape(name.encode()) + rb"':\s*'([0-9a-f]{64})',",
            fixture[number - 1],
        )
        if not match:
            raise SystemExit(f"Historical digest structure differs for {name}")
        digest = hashlib.sha256(historical_bytes(f"test-vectors/{name}")).hexdigest()
        if match.group(1).decode() != digest:
            raise SystemExit(f"Historical digest verification failed for {name}")
    print("Verified two exact historical public vector SHA-256 fingerprints")


if __name__ == "__main__":
    verify()
