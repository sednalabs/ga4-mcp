from datetime import date
from pathlib import Path
import tempfile
import unittest

from serde_with_source_check import URL, validate

REV = "0f467dccf6568b4913ba6be4f91825313cc62272"
CUSTODY = f'''[serde_with]
owner = "Sedna Labs maintainers"
work_item = "w19594/w21049"
recorded_on = 2026-12-11
expires = 2027-01-09
version = "3.25.0"
url = "{URL}"
rev = "{REV}"
tree = "bfc2d3bfd2745a1650da9f165616855151b5e6e5"
registry_sha256 = "56cb1ca7c93ae63d6439b5250f6b6b040f7e121f32e5dd2f5d523dd4149b3204"
manifest_sha256 = "d192e7d078b2cfb00f325dd7cec6976dc46a8e2b513d463b36968e5e8ed6910c"
'''
MANIFEST = f'''[patch.crates-io]
serde_with = {{ git = "{URL}", rev = "{REV}" }}
'''
LOCK = f'''[[package]]
name = "serde_with"
version = "3.25.0"
source = "git+{URL}?rev={REV}#{REV}"
'''
DENY = f'''[sources]
allow-git = ["https://github.com/sednalabs/mcp-toolkit-rs", "https://github.com/sednalabs/rust-sdk", "{URL}"]
'''


class SerdeWithSourceChecks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / ".cargo").mkdir()
        for path, value in (("Cargo.toml", MANIFEST), ("Cargo.lock", LOCK), ("deny.toml", DENY), (".cargo/source-custody.toml", CUSTODY)):
            (self.root / path).write_text(value)

    def check(self, today=date(2026, 12, 11)):
        return validate(self.root, today)

    def test_exact_source_and_expiry(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(date(2027, 1, 8)), [])
        self.assertTrue(self.check(date(2027, 1, 9)))

    def test_manifest_drift_and_path_are_rejected(self):
        for patch in (MANIFEST.replace(REV, "a" * 40), MANIFEST.replace("rev =", "branch ="), '[patch.crates-io]\nserde_with = { path = "local" }\n'):
            (self.root / "Cargo.toml").write_text(patch)
            self.assertTrue(self.check())

    def test_other_source_packages_and_chrono_are_rejected(self):
        for extra in (LOCK.replace('name = "serde_with"', 'name = "other"'), '[[package]]\nname = "chrono"\nversion = "0.4.45"\n', LOCK):
            (self.root / "Cargo.lock").write_text(LOCK + extra)
            self.assertTrue(self.check())

    def test_source_allowlist_and_missing_record_are_rejected(self):
        (self.root / "deny.toml").write_text(DENY.replace("]", ', "https://github.com/elsewhere/repo"]', 1))
        self.assertTrue(self.check())
        (self.root / "deny.toml").write_text(DENY)
        (self.root / ".cargo/source-custody.toml").unlink()
        self.assertTrue(self.check())

    def test_return_to_registry_requires_removing_custody_and_allowlist(self):
        (self.root / ".cargo/source-custody.toml").unlink()
        (self.root / "Cargo.toml").write_text("")
        (self.root / "Cargo.lock").write_text(LOCK.replace(f'git+{URL}?rev={REV}#{REV}', 'registry+https://github.com/rust-lang/crates.io-index'))
        (self.root / "deny.toml").write_text(DENY.replace(f', "{URL}"', ''))
        self.assertEqual(self.check(), [])


if __name__ == "__main__":
    unittest.main()
