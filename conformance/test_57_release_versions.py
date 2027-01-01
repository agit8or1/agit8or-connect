"""Release indexing must fail closed on mismatched PHP package versions."""
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import sdk_release


class ReleasePhpVersionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dist = Path(self.temp.name)
        self.archive = self.dist / "agit8or-connect-php.tar.gz"
        self.name = "agit8or-connect-php/src/Protocol.php"
        self.source = (ROOT / "php/src/Protocol.php").read_bytes()
        self.tag = "v" + json.loads((ROOT / "typescript/package.json").read_text())["version"]
        for role in sdk_release.ROLES:
            (self.dist / f"{role}-kit.tar.gz").write_bytes(b"test fixture")

    def package(self, entries):
        with tarfile.open(self.archive, "w:gz") as tar:
            for name, data in entries:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

    def test_matching_artifact_can_be_indexed(self):
        self.package([(self.name, self.source)])
        index = sdk_release.create(self.dist, self.tag, "a" * 40)
        self.assertEqual(index["tag"], self.tag)

    def test_wrong_release_tag_is_rejected(self):
        self.package([(self.name, self.source)])
        with self.assertRaisesRegex(ValueError, "PHP SDK version mismatch"):
            sdk_release.create(self.dist, "v0.0.0", "a" * 40)

    def test_modified_packaged_source_is_rejected(self):
        self.package([(self.name, self.source.replace(b"final class", b"other class"))])
        with self.assertRaisesRegex(ValueError, "differs from reviewed source"):
            sdk_release.create(self.dist, self.tag, "a" * 40)

    def test_missing_protocol_file_is_rejected(self):
        self.package([])
        with self.assertRaisesRegex(ValueError, "missing, ambiguous, or invalid"):
            sdk_release.create(self.dist, self.tag, "a" * 40)

    def test_duplicate_protocol_file_is_rejected(self):
        self.package([(self.name, self.source), (self.name, self.source)])
        with self.assertRaisesRegex(ValueError, "missing, ambiguous, or invalid"):
            sdk_release.create(self.dist, self.tag, "a" * 40)


if __name__ == "__main__":
    unittest.main()
