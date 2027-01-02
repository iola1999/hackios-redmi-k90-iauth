# SPDX-License-Identifier: GPL-3.0-or-later
"""K90 Rootless package metadata and build contract tests."""

import hashlib
import io
import json
import plistlib
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "com.annibale.appleauth"
VERSION = "0.7.0-k90.4"
ARCH = "iphoneos-arm64"
DEB_NAME = f"{PACKAGE}_{VERSION}_{ARCH}.deb"
DEB = ROOT / "out" / DEB_NAME
MANIFEST = ROOT / "out" / "appleauth.json"

DAEMONS = {
    f"{PACKAGE}.anisetted.plist": (f"{PACKAGE}.anisetted", "/var/jb/usr/libexec/idroid-anisetted", "6969"),
    f"{PACKAGE}.nacd.plist": (f"{PACKAGE}.nacd", "/var/jb/usr/libexec/idroid-nacd", "19836"),
    f"{PACKAGE}.fairplayd.plist": (f"{PACKAGE}.fairplayd", "/var/jb/usr/libexec/idroid-fairplayd", "6968"),
}

EXECUTABLES = {
    "./var/jb/usr/libexec/idroid-anisetted",
    "./var/jb/usr/libexec/idroid-nacd",
    "./var/jb/usr/libexec/idroid-fairplayd",
    "./var/jb/usr/libexec/idroid-auth-selftest",
    "./var/jb/usr/lib/TweakInject/AuthCompat.dylib",
    "./var/jb/Applications/AppleAuthImporter.app/AppleAuthImporter",
}

REQUIRED_FILES = EXECUTABLES | {
    "./var/jb/usr/lib/TweakInject/AuthCompat.plist",
    "./var/jb/Applications/AppleAuthImporter.app/Info.plist",
    "./var/jb/Applications/AppleAuthImporter.app/PkgInfo",
    "./var/jb/Applications/AppleAuthImporter.app/_CodeSignature/CodeResources",
}

REQUIRED_DIRS = {
    ".",
    "./var",
    "./var/jb",
    "./var/jb/usr",
    "./var/jb/usr/libexec",
    "./var/jb/usr/lib",
    "./var/jb/usr/lib/TweakInject",
    "./var/jb/Library",
    "./var/jb/Library/LaunchDaemons",
    "./var/jb/Applications",
    "./var/jb/Applications/AppleAuthImporter.app",
    "./var/jb/Applications/AppleAuthImporter.app/_CodeSignature",
}


def parse_control(text: str) -> dict:
    fields = {}
    key = None
    for line in text.splitlines():
        if line.startswith((" ", "\t")):
            if key:
                fields[key] += "\n" + line
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        fields[key] = value.strip()
    return fields


def read_deb_members(path: Path) -> list:
    data = path.read_bytes()
    if data[:8] != b"!<arch>\n":
        raise AssertionError("missing ar magic")
    members = []
    pos = 8
    while pos < len(data):
        header = data[pos:pos + 60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise AssertionError(f"bad ar header at {pos}")
        name = header[:16].decode("ascii").strip()
        size = int(header[48:58].decode("ascii").strip())
        payload = data[pos + 60:pos + 60 + size]
        members.append((name, payload))
        pos += 60 + size + (size % 2)
    return members


def tar_members(blob: bytes):
    tf = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
    return {member.name: member for member in tf.getmembers()}, tf


class ControlMetadataTests(unittest.TestCase):
    def test_rootless_package_identity(self):
        control = parse_control((ROOT / "DEBIAN/control").read_text(encoding="utf-8"))
        self.assertEqual(control["Package"], PACKAGE)
        self.assertEqual(control["Name"], "HackiOS Apple Auth（K90）")
        self.assertEqual(control["Version"], VERSION)
        self.assertEqual(control["Architecture"], ARCH)
        self.assertIn("ellekit", control["Depends"])
        self.assertNotIn("SileoDepiction", control)

    def test_old_package_id_is_gone_from_package_metadata(self):
        paths = [
            ROOT / "DEBIAN/control",
            ROOT / "pkg/var/jb/Applications/AppleAuthImporter.app/Info.plist",
            *sorted((ROOT / "pkg/var/jb/Library/LaunchDaemons").glob("*.plist")),
        ]
        for path in paths:
            self.assertNotIn("dev.idroid.ext", path.read_text(encoding="utf-8"), str(path))


class LaunchDaemonTests(unittest.TestCase):
    def test_k90_daemons_keep_program_paths_and_ports(self):
        daemon_dir = ROOT / "pkg/var/jb/Library/LaunchDaemons"
        self.assertEqual(sorted(p.name for p in daemon_dir.glob("*.plist")), sorted(DAEMONS))
        for filename, (label, program, port) in DAEMONS.items():
            plist = plistlib.loads((daemon_dir / filename).read_bytes())
            self.assertEqual(plist["Label"], label, filename)
            self.assertEqual(plist["ProgramArguments"], [program, "--port", port], filename)
            self.assertTrue(plist["RunAtLoad"], filename)
            self.assertTrue(plist["KeepAlive"], filename)


class ImporterBundleTests(unittest.TestCase):
    def setUp(self):
        self.info = plistlib.loads(
            (ROOT / "pkg/var/jb/Applications/AppleAuthImporter.app/Info.plist").read_bytes()
        )

    def test_bundle_identity_and_minimum_os(self):
        self.assertEqual(self.info["CFBundleIdentifier"], f"{PACKAGE}.importer")
        self.assertEqual(self.info["LSMinimumSystemVersion"], "26.0")
        self.assertEqual(self.info["CFBundleExecutable"], "AppleAuthImporter")

    def test_url_scheme_and_document_types(self):
        scheme = f"{PACKAGE}.fpauth"
        url_types = self.info["CFBundleURLTypes"]
        self.assertEqual([entry["CFBundleURLName"] for entry in url_types], [f"{PACKAGE}.importer"])
        self.assertEqual(url_types[0]["CFBundleURLSchemes"], [scheme])
        exported = self.info["UTExportedTypeDeclarations"]
        self.assertEqual([entry["UTTypeIdentifier"] for entry in exported], [scheme])
        handlers = self.info["CFBundleDocumentTypes"]
        self.assertIn(scheme, handlers[0]["LSItemContentTypes"])
        source = (ROOT / "src/idroid_importer.m").read_text(encoding="utf-8")
        self.assertIn(f'isEqualToString:@"{scheme}"', source)
        self.assertNotIn("idroidappleauth", source)


class BuildScriptTests(unittest.TestCase):
    def test_default_deployment_target_is_ios_26(self):
        for name in ("build.sh", "build_deps.sh"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn('IOS_MIN_VER="${IOS_MIN_VER:-26.0}"', text, name)
            self.assertNotIn("27.0", text, name)

    def test_build_packs_only_k90_rootless_deb(self):
        text = (ROOT / "build.sh").read_text(encoding="utf-8")
        self.assertNotIn("iphoneos-arm64e", text)
        self.assertIn("arch=\"iphoneos-arm64\"", text)
        self.assertIn('deb="$OUT/${PACKAGE}_${VERSION}_${arch}.deb"', text)
        self.assertEqual(text.count("\npack_deb\n"), 1)

    def test_upstream_publishing_is_not_used_by_fork(self):
        for name in ("release.yml", "sileo-repo.yml"):
            text = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
            self.assertIn("github.repository == 'tiann/iauth'", text, name)


@unittest.skipUnless(DEB.exists(), f"built package not present: {DEB}")
class BuiltPackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.members = read_deb_members(DEB)
        cls.by_name = dict(cls.members)
        with tarfile.open(
            fileobj=io.BytesIO(cls.by_name["control.tar.gz"]), mode="r:gz"
        ) as control_tar:
            cls.control = parse_control(control_tar.extractfile("./control").read().decode("utf-8"))
        cls.data_members, cls.data_tar = tar_members(cls.by_name["data.tar.gz"])

    @classmethod
    def tearDownClass(cls):
        cls.data_tar.close()

    def test_archive_member_order_and_control(self):
        self.assertEqual(
            [name for name, _ in self.members],
            ["debian-binary", "control.tar.gz", "data.tar.gz"],
        )
        self.assertEqual(self.by_name["debian-binary"], b"2.0\n")
        self.assertEqual(self.control["Package"], PACKAGE)
        self.assertEqual(self.control["Version"], VERSION)
        self.assertEqual(self.control["Architecture"], ARCH)
        self.assertIn("ellekit", self.control["Depends"])

    def test_data_tree_is_rootless_only(self):
        self.assertTrue(REQUIRED_FILES <= set(self.data_members))
        self.assertTrue(REQUIRED_DIRS <= set(self.data_members))
        for name, member in self.data_members.items():
            self.assertTrue(name == "." or name == "./var" or name == "./var/jb"
                            or name.startswith("./var/jb/"), name)
            self.assertTrue(member.isdir() or member.isfile(), name)
            self.assertEqual(member.uid, 0, name)
            self.assertEqual(member.gid, 0, name)
            expected_mode = 0o755 if member.isdir() or name in EXECUTABLES else 0o644
            self.assertEqual(member.mode & 0o7777, expected_mode, name)

    def test_packaged_manifest_values(self):
        for filename, (label, program, port) in DAEMONS.items():
            member = self.data_members[f"./var/jb/Library/LaunchDaemons/{filename}"]
            plist = plistlib.loads(self.data_tar.extractfile(member).read())
            self.assertEqual(plist["Label"], label)
            self.assertEqual(plist["ProgramArguments"], [program, "--port", port])
        info = plistlib.loads(
            self.data_tar.extractfile(
                self.data_members["./var/jb/Applications/AppleAuthImporter.app/Info.plist"]
            ).read()
        )
        self.assertEqual(info["CFBundleIdentifier"], f"{PACKAGE}.importer")
        self.assertEqual(info["CFBundleShortVersionString"], VERSION)
        self.assertEqual(info["CFBundleVersion"], VERSION)
        self.assertEqual(info["CFBundleURLTypes"][0]["CFBundleURLSchemes"], [f"{PACKAGE}.fpauth"])
        self.assertEqual(info["LSMinimumSystemVersion"], "26.0")
        compat = plistlib.loads(
            self.data_tar.extractfile(
                self.data_members["./var/jb/usr/lib/TweakInject/AuthCompat.plist"]
            ).read()
        )
        self.assertEqual(compat["Filter"]["Mode"], "Any")

    def test_latest_manifest_matches_built_deb(self):
        self.assertTrue(MANIFEST.is_file(), f"missing manifest: {MANIFEST}")
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        deb_bytes = DEB.read_bytes()
        expected = {
            "architecture": ARCH,
            "name": DEB_NAME,
            "package": PACKAGE,
            "sha256": hashlib.sha256(deb_bytes).hexdigest(),
            "size": len(deb_bytes),
            "url": f"https://github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v{VERSION}/{DEB_NAME}",
            "version": VERSION,
        }
        self.assertEqual(manifest, expected)

    def test_anisetted_binary_carries_xcode_gsa_headers_and_valid_signature(self):
        anisetted_bytes = self.data_tar.extractfile(
            self.data_members["./var/jb/usr/libexec/idroid-anisetted"]
        ).read()
        for needle in (
            b"text/x-xml-plist",
            b"X-Apple-Client-App-Name",
            b"Xcode",
            b"X-Apple-I-Client-Bundle-Id",
            b"com.apple.dt.Xcode",
            b"X-Apple-App-Info",
            b"com.apple.gs.xcode.auth",
            b"X-Xcode-Version",
            b"27.0 (27A5218g)",
            b"X-Apple-I-SRL-NO",
            b"gsa_header_version",
            b"sec-fetch-site",
            b"{\"ok\":false,\"error\":\"busy\"}",
        ):
            self.assertIn(needle, anisetted_bytes, needle.decode("ascii"))
        self.assertNotIn(b"\x00Setup\x00", anisetted_bytes)

        for daemon_rel in (
            "./var/jb/usr/libexec/idroid-nacd",
            "./var/jb/usr/libexec/idroid-fairplayd",
        ):
            dbytes = self.data_tar.extractfile(self.data_members[daemon_rel]).read()
            self.assertIn(b"sec-fetch-site", dbytes, daemon_rel)
            self.assertIn(b"{\"ok\":false,\"error\":\"busy\"}", dbytes, daemon_rel)

        if shutil.which("lipo") and shutil.which("codesign"):
            with tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp)
                self.data_tar.extractall(stage, filter="data")
                arm64e_bins = [
                    "var/jb/usr/libexec/idroid-anisetted",
                    "var/jb/usr/libexec/idroid-auth-selftest",
                    "var/jb/usr/lib/TweakInject/AuthCompat.dylib",
                    "var/jb/Applications/AppleAuthImporter.app/AppleAuthImporter",
                ]
                arm64_bins = [
                    "var/jb/usr/libexec/idroid-nacd",
                    "var/jb/usr/libexec/idroid-fairplayd",
                ]
                for rel in arm64e_bins:
                    info = subprocess.check_output(["lipo", "-info", str(stage / rel)], text=True)
                    self.assertIn("arm64e", info, rel)
                for rel in arm64_bins:
                    info = subprocess.check_output(["lipo", "-info", str(stage / rel)], text=True)
                    self.assertIn("arm64", info, rel)
                    self.assertNotIn("arm64e", info, rel)
                for rel in [
                    "var/jb/usr/libexec/idroid-anisetted",
                    "var/jb/usr/libexec/idroid-nacd",
                    "var/jb/usr/libexec/idroid-fairplayd",
                    "var/jb/usr/libexec/idroid-auth-selftest",
                    "var/jb/usr/lib/TweakInject/AuthCompat.dylib",
                    "var/jb/Applications/AppleAuthImporter.app",
                ]:
                    subprocess.run(
                        ["codesign", "--verify", "--strict", str(stage / rel)],
                        check=True,
                        capture_output=True,
                        text=True,
                    )


if __name__ == "__main__":
    unittest.main()
