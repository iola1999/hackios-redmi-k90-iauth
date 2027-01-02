# SPDX-License-Identifier: GPL-3.0-or-later
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).with_name("fairplay_download_test.mm")


@unittest.skipUnless(shutil.which("clang++"), "no clang++ compiler")
class FairPlayDownloadTests(unittest.TestCase):
    def test_fairplay_cdn_retry_and_predicates_asan_ubsan(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fairplay_download_test"
            work = Path(tmp) / "work"
            work.mkdir()
            cmd = [
                "clang++",
                "-std=c++20",
                "-fobjc-arc",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-framework",
                "Foundation",
                str(SOURCE),
                "-o",
                str(binary),
            ]
            subprocess.run(cmd, check=True)
            result = subprocess.run([str(binary), str(work)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)


if __name__ == "__main__":
    unittest.main()
