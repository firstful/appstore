#!/usr/bin/env python3
"""Tests for the publish path's version enforcement.

Run: python3 -m pytest test_publish.py -q   (or: python3 test_publish.py)

versionCode is the field Android enforces on install: a store that serves a
catalog entry whose APK has a non-increasing versionCode is serving an APK
nobody can install. These tests pin that the store refuses such publishes and
never damages what it is already serving.

Needs one real APK to exercise the AXML path: set APK to a signed release APK
(default: the store's own Pocket APK if present).
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import server
from axml import version_code_from_apk

APK = os.environ.get("APK", "/tmp/store-apks/pocket.apk")


@unittest.skipUnless(os.path.exists(APK), f"needs a real APK at {APK}")
class TestPublishEnforcement(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = Path(self.tmp.name)
        (self.data / "version").mkdir()
        (self.data / "apk/Pocket").mkdir(parents=True)
        self._old_data, self._old_token = server.DATA, server.TOKEN
        server.DATA, server.TOKEN = self.data, "tok"
        from fastapi.testclient import TestClient
        self.client = TestClient(server.app)
        self.vc = version_code_from_apk(APK)
        self.sha = hashlib.sha256(open(APK, "rb").read()).hexdigest()

    def tearDown(self):
        server.DATA, server.TOKEN = self._old_data, self._old_token
        self.tmp.cleanup()

    def publish(self, manifest, body=None):
        with open(body or APK, "rb") as f:
            return self.client.post(
                "/publish/Pocket/app-release.apk",
                headers={"X-Publish-Token": "tok"},
                files={"payload": ("app-release.apk", f, "application/vnd.android.package-archive")},
                data={"manifest": json.dumps(manifest)},
            )

    def set_published(self, code, sha=None):
        (self.data / "version/com.sutliff.pocket.json").write_text(json.dumps({
            "app": "com.sutliff.pocket", "versionCode": code,
            "sha256": sha or self.sha, "apk": "apk/Pocket/app-release.apk", "version": "1",
        }))

    def served_vc(self):
        return version_code_from_apk(str(self.data / "apk/Pocket/app-release.apk"))

    def test_publish_derives_versioncode_from_apk_not_manifest(self):
        r = self.publish({"app": "com.sutliff.pocket", "versionCode": self.vc + 999})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["versionCode"], self.vc)
        self.assertEqual(json.loads(
            (self.data / "version/com.sutliff.pocket.json").read_text())["versionCode"], self.vc)

    def test_regression_is_rejected_and_served_apk_untouched(self):
        self.assertEqual(self.publish({"app": "com.sutliff.pocket"}).status_code, 200)
        self.set_published(self.vc + 50)
        r = self.publish({"app": "com.sutliff.pocket"})
        self.assertEqual(r.status_code, 409)
        self.assertIn("would reject", r.json()["detail"])
        self.assertEqual(self.served_vc(), self.vc)

    def test_same_code_different_bytes_is_rejected(self):
        self.set_published(self.vc, sha="0" * 64)
        r = self.publish({"app": "com.sutliff.pocket"})
        self.assertEqual(r.status_code, 409)
        self.assertIn("bump the version", r.json()["detail"])

    def test_same_code_same_bytes_is_idempotent(self):
        self.set_published(self.vc)
        self.assertEqual(self.publish({"app": "com.sutliff.pocket"}).status_code, 200)

    def test_unparseable_apk_is_rejected_without_touching_store(self):
        self.assertEqual(self.publish({"app": "com.sutliff.pocket"}).status_code, 200)
        garbage = self.data / "garbage.apk"
        garbage.write_bytes(b"not an apk")
        r = self.publish({"app": "com.sutliff.pocket"}, body=str(garbage))
        self.assertEqual(r.status_code, 422)
        self.assertEqual(self.served_vc(), self.vc)

    def test_missing_publish_token_is_rejected(self):
        r = self.client.post(
            "/publish/Pocket/app-release.apk",
            files={"payload": ("app-release.apk", open(APK, "rb"), "application/vnd.android.package-archive")},
            data={"manifest": json.dumps({"app": "com.sutliff.pocket"})},
        )
        self.assertEqual(r.status_code, 401)


    def test_unsigned_apk_is_rejected(self):
        """An unsigned APK can never install; it must not replace a good entry."""
        import zipfile
        unsigned = self.data / "unsigned.apk"
        with zipfile.ZipFile(APK) as src, zipfile.ZipFile(unsigned, "w") as dst:
            for item in src.infolist():
                name = item.filename.upper()
                if name.startswith("META-INF/") and name.endswith((".RSA", ".DSA", ".EC", ".SF")):
                    continue
                dst.writestr(item, src.read(item.filename))
        # strip the v2 block too by rebuilding without it is hard; if a v2 block
        # survives the rebuild the APK still counts as signed, so only assert
        # when the rebuilt file really is unsigned.
        if server.apk_is_signed(unsigned):
            self.skipTest("rebuilt APK still carries a v2 signing block")
        r = self.publish({"app": "com.sutliff.pocket"}, body=str(unsigned))
        self.assertEqual(r.status_code, 422)
        self.assertIn("signature", r.json()["detail"])
        self.assertFalse((self.data / "version/com.sutliff.pocket.json").exists())

    def test_signed_apk_is_accepted(self):
        self.assertTrue(server.apk_is_signed(Path(APK)))
        self.assertEqual(self.publish({"app": "com.sutliff.pocket"}).status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
