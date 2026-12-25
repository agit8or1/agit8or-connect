"""Generate a release index over locally built role kits; no network access."""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROLES = ("clientst0r", "rem0te", "opnmgr", "st0r")


def create(dist: Path, tag: str, commit: str) -> dict:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("only stable release tags may be indexed")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("source commit must be a full SHA")
    policy = json.loads((ROOT / "sdk-update-policy.json").read_text())
    kits = {}
    for role in ROLES:
        path = dist / f"{role}-kit.tar.gz"
        kits[role] = {"asset": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                      "bytes": path.stat().st_size, "sdk": policy["roles"][role]}
    return {"schema": "agit8or-connect/sdk-release/1", "tag": tag, "source_commit": commit,
            "minimum_version": policy["minimum_version"], "revoked_versions": policy["revoked_versions"],
            "kits": kits}


if __name__ == "__main__":
    output, tag, commit = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    (output / "sdk-release.json").write_text(json.dumps(create(output, tag, commit), indent=2, sort_keys=True) + "\n")
