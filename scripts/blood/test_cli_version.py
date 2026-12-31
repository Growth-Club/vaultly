"""The website, benchmarks and release archives must identify one version."""
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import cli_version


class VersionTests(unittest.TestCase):
    def test_numeric_release(self):
        self.assertRegex(cli_version.version(), r"^[0-9]+\.[0-9]+\.[0-9]+$")

    def test_reject_ambiguous_or_incomplete_metadata(self):
        row = 'priv const VERSION: str = r##"1.2.3"##'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contract.blood"
            with patch.object(cli_version, "CONTRACT", path):
                path.write_text(row + "\n")
                self.assertEqual(cli_version.version(), "1.2.3")
                for contents in ("", row + "\n" + row, row.replace("1.2.3", "v1.2.3"),
                                 row.replace("1.2.3", "1..3"), row.replace("1.2.3", "1.2.3-preview")):
                    with self.subTest(contents=contents), self.assertRaises(ValueError):
                        path.write_text(contents + "\n")
                        cli_version.version()


if __name__ == "__main__":
    unittest.main()
