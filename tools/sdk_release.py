"""Generate a release index over locally built role kits; no network access."""
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROLES = ("clientst0r", "rem0te", "opnmgr", "st0r")


def verify_php_version(archive: Path, tag: str) -> None:
    """Bind the PHP version constant in the packaged bytes to the stable release tag."""
    source = (ROOT / "php" / "src" / "Protocol.php").read_bytes()
    versions = re.findall(rb"^[ \t]*public const SDK_VERSION = '([^'\r\n]+)';[ \t]*$", source, re.MULTILINE)
    if versions != [tag[1:].encode("ascii")]:
        raise ValueError("PHP SDK version mismatch")
    name = "agit8or-connect-php/src/Protocol.php"
    with tarfile.open(archive, "r:gz") as packaged:
        members = [member for member in packaged.getmembers() if member.name == name]
        if len(members) != 1 or not members[0].isreg() or members[0].size != len(source):
            raise ValueError("PHP SDK protocol file missing, ambiguous, or invalid")
        with packaged.extractfile(members[0]) as file:
            if file.read() != source:
                raise ValueError("PHP SDK packaged protocol differs from reviewed source")


def create(dist: Path, tag: str, commit: str) -> dict:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("only stable release tags may be indexed")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("source commit must be a full SHA")
    verify_php_version(dist / "agit8or-connect-php.tar.gz", tag)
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
