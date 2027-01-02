# SPDX-License-Identifier: GPL-3.0-or-later
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).with_name("daemon_security_test.cpp")


@unittest.skipUnless(shutil.which("clang++"), "no clang++ compiler")
class DaemonSecurityTests(unittest.TestCase):
    def _compile_and_run(self, sanitize_flags):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "daemon_security_test"
            work = Path(tmp) / "work"
            work.mkdir()
            cmd = [
                "clang++",
                "-std=c++20",
                "-Wall",
                "-Wextra",
                "-Werror",
                *sanitize_flags,
                str(SOURCE),
                "-o",
                str(binary),
            ]
            subprocess.run(cmd, check=True)
            result = subprocess.run([str(binary), str(work)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_request_guard_limiter_and_safe_tmp_io_asan_ubsan(self):
        self._compile_and_run(["-fsanitize=address,undefined", "-fno-sanitize-recover=all"])

    def test_request_guard_limiter_and_safe_tmp_io_tsan(self):
        self._compile_and_run(["-fsanitize=thread", "-fno-sanitize-recover=all"])


if __name__ == "__main__":
    unittest.main()
