"""Dependency boundary tests; these do not substitute for the actual Java build."""
import base64
import importlib.util
import json
import zipfile
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

SPEC = importlib.util.spec_from_file_location("provider_build", Path(__file__).with_name("build.py"))
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.item = {"path": "x.jar", "size": 4, "sha256": builder.digest(b"good"),
                     "url": builder.REPOSITORIES["javacard-pro"] + "x.jar"}

    def response(self, url, data=b"good"):
        response = MagicMock(url=url)
        response.__enter__.return_value = response
        response.read.return_value = data
        return response

    def error(self, code, retry="5"):
        return HTTPError(self.item["url"], code, "failure", {"Retry-After": retry}, None)

    def hydrate(self):
        builder.hydrate({"artifacts": [self.item]}, self.root, download=True)

    def test_redirect_is_checked_before_following_it(self):
        handler = builder.RepositoryRedirect()
        request = builder.urllib.request.Request(self.item["url"])
        for target in ("file:///tmp/x.jar", "http://mvn.javacard.pro/public/x.jar", "https://example.org/x.jar"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                handler.redirect_request(request, None, 302, "Found", {}, target)
        allowed = self.item["url"] + ".redirect"
        redirected = handler.redirect_request(request, None, 302, "Found", {}, allowed)
        self.assertEqual(redirected.full_url, allowed)

    @patch("urllib.request.OpenerDirector.open")
    def test_central_throttle_moves_remaining_downloads_to_mirror(self, fetch):
        central = builder.REPOSITORIES["central"]
        mirror = builder.CENTRAL_MIRROR
        self.item["url"] = central + "x.jar"
        second = dict(self.item, path="y.jar", url=central + "y.jar")
        fetch.side_effect = [self.error(429), self.response(mirror + "x.jar"), self.response(mirror + "y.jar")]
        builder.hydrate({"artifacts": [self.item, second]}, self.root, download=True)
        self.assertEqual([c.args[0] for c in fetch.call_args_list],
                         [central + "x.jar", mirror + "x.jar", mirror + "y.jar"])
        self.assertEqual((self.root / "y.jar").read_bytes(), b"good")

    @patch("time.sleep")
    @patch("urllib.request.OpenerDirector.open")
    def test_vendor_retries_same_url_after_requested_delay(self, fetch, sleep):
        fetch.side_effect = [self.error(429), self.response(self.item["url"])]
        self.hydrate()
        sleep.assert_called_once_with(5)
        self.assertEqual([c.args[0] for c in fetch.call_args_list], [self.item["url"]] * 2)

    @patch("time.time", return_value=0)
    def test_retry_after_date_and_malformed_header(self, now):
        self.assertEqual(builder.retry_delay("Thu, 01 Jan 1970 00:00:12 GMT", 0), 12)
        self.assertTrue(4 <= builder.retry_delay("invalid", 2) < 5)

    @patch("time.sleep")
    @patch("urllib.request.OpenerDirector.open")
    def test_retry_budget_and_permanent_errors(self, fetch, sleep):
        for code, retry, attempts in [(503, "5", 4), (429, "120", 1), (404, "5", 1)]:
            with self.subTest(code=code):
                fetch.reset_mock()
                sleep.reset_mock()
                fetch.side_effect = self.error(code, retry)
                with self.assertRaises(HTTPError):
                    self.hydrate()
                self.assertEqual(fetch.call_count, attempts)
                self.assertEqual(sleep.call_count, attempts - 1)
                self.assertFalse((self.root / "x.jar").exists())

    @patch("urllib.request.OpenerDirector.open")
    def test_mirror_mismatch_or_redirect_is_never_published(self, fetch):
        self.item["url"] = builder.REPOSITORIES["central"] + "x.jar"
        for url, data in [(builder.CENTRAL_MIRROR + "x.jar", b"evil"), ("https://example.org/x.jar", b"good")]:
            fetch.side_effect = [self.error(429), self.response(url, data)]
            with self.assertRaises(ValueError):
                self.hydrate()
            self.assertFalse((self.root / "x.jar").exists())


class DependencyBoundaryTests(unittest.TestCase):
    def test_unsafe_names_are_rejected(self):
        for name in ("../x", "/x", "x/../y", "C:/x", "x\\y", ""):
            with self.subTest(name=name), self.assertRaises(ValueError):
                builder.relative_path(name)

    def test_only_locked_inputs_are_copied_to_fresh_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "approved.jar").write_bytes(b"approved")
            (source / "unlisted.jar").write_bytes(b"injected")
            item = {"path": "approved.jar", "size": 8, "sha256": builder.digest(b"approved")}
            destination = root / "fresh"
            builder.hydrate({"artifacts": [item]}, destination, source_repository=source)
            self.assertEqual([p.name for p in destination.iterdir()], ["approved.jar"])

    def test_bad_digest_preserves_existing_cache_entry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "x.jar").write_bytes(b"original")
            item = {"path": "x.jar", "size": 8, "sha256": builder.digest(b"modified"),
                    "inline": base64.b64encode(b"modified").decode()}
            with self.assertRaises(ValueError):
                builder.hydrate({"artifacts": [item]}, root)
            self.assertEqual((root / "x.jar").read_bytes(), b"original")

    def test_parent_symlink_cannot_escape_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache, outside = root / "cache", root / "outside"
            cache.mkdir()
            outside.mkdir()
            (cache / "alias").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                builder.confined(cache, "alias/x.jar")

    def test_invalid_inline_bytes_are_not_published(self):
        with tempfile.TemporaryDirectory() as temporary:
            item = {"path": "x.jar", "size": 4, "sha256": builder.digest(b"good"),
                    "inline": base64.b64encode(b"evil").decode()}
            with self.assertRaises(ValueError):
                builder.hydrate({"artifacts": [item]}, temporary)
            self.assertFalse((Path(temporary) / "x.jar").exists())

    def test_unknown_download_origin_is_rejected_before_network(self):
        with tempfile.TemporaryDirectory() as temporary:
            item = {"path": "x.jar", "size": 4, "sha256": builder.digest(b"good"),
                    "url": "https://untrusted.example/x.jar"}
            with self.assertRaisesRegex(ValueError, "Unapproved"):
                builder.hydrate({"artifacts": [item]}, temporary, download=True)

    def test_artifact_provenance_rejects_missing_stale_and_modified_output(self):
        lock = builder.load_lock(builder.HERE / "dependency-lock.json")
        lock["sourceFiles"] = {"LICENSE": builder.digest(b"synthetic license")}
        with tempfile.TemporaryDirectory() as temporary:
            artifact = Path(temporary) / "jcard.jar"
            with self.assertRaises(ValueError):
                builder.verify_artifact(lock, artifact)
            artifact.write_bytes(b"synthetic artifact")
            provenance = {"sourceCommit": builder.SOURCE_COMMIT, "sdkCommit": builder.SDK_COMMIT,
                          "patchSha256": lock["patchSha256"], "mavenSha256": builder.MAVEN["sha256"],
                          "lockSha256": builder.digest(json.dumps(lock, sort_keys=True, separators=(",", ":")).encode()),
                          "artifactSha256": builder.digest(artifact.read_bytes()), "javaVersion": 'openjdk version "17.0.1"'}
            licenses = artifact.with_suffix(".licenses.zip")
            with zipfile.ZipFile(licenses, "w") as bundle:
                for name in lock["sourceFiles"]:
                    if name == "LICENSE" or name.startswith("LICENSES/"):
                        bundle.writestr(name, b"synthetic license")
            provenance["licensesSha256"] = builder.digest(licenses.read_bytes())
            metadata = artifact.with_suffix(".provenance.json")
            metadata.write_text(json.dumps(provenance))
            builder.verify_artifact(lock, artifact)
            artifact.write_bytes(b"modified artifact")
            with self.assertRaises(ValueError):
                builder.verify_artifact(lock, artifact)
            artifact.write_bytes(b"synthetic artifact")
            provenance["lockSha256"] = "0" * 64
            metadata.write_text(json.dumps(provenance))
            with self.assertRaises(ValueError):
                builder.verify_artifact(lock, artifact)

    def test_ant_default_and_explicit_override_have_distinct_verification(self):
        import xml.etree.ElementTree as xml
        root = xml.parse(builder.HERE.parents[1] / "build/build.xml").getroot()
        targets = {node.attrib["name"]: node for node in root.findall("target")}
        self.assertEqual(targets["verify-jcard-default"].attrib["unless"], "jcard.engine.override")
        self.assertEqual(targets["report-jcard-override"].attrib["if"], "jcard.engine.override")
        self.assertIn("verify-jcard-provider", targets["resolve-test-deps"].attrib["depends"])
        default = next(node for node in root.findall("property") if node.attrib.get("name") == "jcard.engine.jar")
        self.assertEqual(default.attrib["location"], "build/jcardengine/jcard.jar")


if __name__ == "__main__":
    unittest.main()
