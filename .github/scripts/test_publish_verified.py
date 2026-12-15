#!/usr/bin/env python3
"""Offline tests only: no API, upload, workflow dispatch or Windows execution."""

import base64
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

SPEC = importlib.util.spec_from_file_location("publisher", Path(__file__).with_name("publish_verified.py"))
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)


def record(name, data):
    return {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def blob(data):
    return {
        "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "blob_sha": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest(),
    }


def request_data():
    remaining, parts = P.KIT["size"], []
    while remaining:
        size = min(512 * 1024, remaining)
        parts.append({"size": size, "sha256": "b" * 64, "blob_sha": "c" * 40})
        remaining -= size
    return {"schema": 1, "kit": {**P.KIT, "parts": parts}}


def request():
    return P.validate_request(json.dumps(request_data()))


class RequestTests(unittest.TestCase):
    def test_exact_pins_and_31_part_transport(self):
        parsed = request()
        self.assertEqual(len(parsed["kit"]["parts"]), 31)
        self.assertEqual(parsed["kit"]["sha256"], P.KIT["sha256"])

    def test_changed_kit_or_invalid_blob_record_rejected(self):
        mutations = (
            lambda value: value["kit"].update(sha256="0" * 64),
            lambda value: value["kit"]["parts"][0].update(size=True),
            lambda value: value["kit"]["parts"][0].update(size=P.MAX_PART + 1),
            lambda value: value["kit"]["parts"][0].update(blob_sha="../bad"),
            lambda value: value["kit"].update(parts=value["kit"]["parts"] * 3),
            lambda value: value.update(target_repository="another/repo"),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate.__code__.co_firstlineno):
                value = request_data()
                mutate(value)
                with self.assertRaises(P.PublicationError):
                    P.validate_request(json.dumps(value))

    def test_duplicate_keys_nonfinite_and_text_asset_traversal_rejected(self):
        for raw in ('{"schema":1,"schema":1}', '{"schema":NaN}', '{"schema":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(P.PublicationError):
                P.validate_request(raw)
        for name in ("../notes.md", "notes.exe", "SHA256SUMS.txt", "a..b.txt", "x/y.json"):
            value = request_data()
            value["extra_assets"] = [{"name": name, **blob(b"notes")}]
            with self.subTest(name=name), self.assertRaises(P.PublicationError):
                P.validate_request(json.dumps(value))

    def test_release_notes_remain_literal_data(self):
        value = request_data()
        value["body"] = "$(touch /tmp/not-executed)\n$" + "{{ secrets.TOKEN }}\n" + chr(96) + "literal" + chr(96)
        parsed = P.validate_request(json.dumps(value))
        self.assertIn(value["body"], P.release_body(parsed))
        self.assertEqual(P.request_identity(parsed), P.request_identity(copy.deepcopy(parsed)))


class BlobTests(unittest.TestCase):
    def setUp(self):
        self.data = b"reviewed transport data\n"
        self.record = blob(self.data)
        self.response = {
            "sha": self.record["blob_sha"], "size": len(self.data), "encoding": "base64",
            "content": base64.encodebytes(self.data).decode(),
        }
        self.api = P.GitHub("offline-test-token")

    def test_blob_checks_git_sha_size_and_sha256(self):
        with patch.object(self.api, "request", return_value=self.response):
            self.assertEqual(self.api.blob(self.record), self.data)

    def test_corrupt_blob_or_forged_git_identity_rejected(self):
        wrong_hash = {**self.record, "sha256": "0" * 64}
        with patch.object(self.api, "request", return_value=self.response):
            with self.assertRaises(P.PublicationError):
                self.api.blob(wrong_hash)
        wrong_git = {**self.record, "blob_sha": "0" * 40}
        response = {**self.response, "sha": wrong_git["blob_sha"]}
        with patch.object(self.api, "request", return_value=response):
            with self.assertRaises(P.PublicationError):
                self.api.blob(wrong_git)

    def test_authenticated_api_cannot_use_another_repository_or_redirect(self):
        with self.assertRaises(P.PublicationError):
            self.api.request("GET", "https://example.com/")
        with self.assertRaises(P.PublicationError):
            self.api.request("GET", "/repos/another/repository/git/blobs/" + "a" * 40)
        self.assertIsNone(P.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.com"))


class ExtractionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def make_zip(self, entries):
        archive = self.root / "kit.zip"
        with zipfile.ZipFile(archive, "w") as output:
            for name, data, mode in entries:
                info = zipfile.ZipInfo(name)
                info.external_attr = mode << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                output.writestr(info, data)
        return archive

    def test_zip_regular_files_only(self):
        archive = self.make_zip([("tools/check.py", b"pass\n", stat.S_IFREG | 0o644)])
        P.safe_extract_zip(archive, self.root / "kit")
        self.assertEqual((self.root / "kit/tools/check.py").read_bytes(), b"pass\n")

    def test_zip_traversal_links_devices_and_executable_rejected(self):
        cases = (
            ("../escape", stat.S_IFREG | 0o644), ("/absolute", stat.S_IFREG | 0o644),
            ("x\\y", stat.S_IFREG | 0o644), ("C:escape", stat.S_IFREG | 0o644),
            ("x\nlog", stat.S_IFREG | 0o644), ("link", stat.S_IFLNK | 0o644),
            ("device", stat.S_IFCHR | 0o644), ("executable", stat.S_IFREG | 0o755),
        )
        for index, (name, mode) in enumerate(cases):
            with self.subTest(name=name):
                archive = self.make_zip([(name, b"data", mode)])
                with self.assertRaises(P.PublicationError):
                    P.safe_extract_zip(archive, self.root / ("bad" + str(index)))
        self.assertFalse((self.root.parent / "escape").exists())

    def test_zip_case_collisions_and_size_bombs_rejected(self):
        archive = self.make_zip([("a", b"1", 0o100644), ("A", b"2", 0o100644)])
        with self.assertRaises(P.PublicationError):
            P.safe_extract_zip(archive, self.root / "collision")
        archive = self.make_zip([("large", b"1234", 0o100644)])
        with patch.object(P, "MAX_UNPACKED", 3), self.assertRaises(P.PublicationError):
            P.safe_extract_zip(archive, self.root / "oversized")

    def test_tar_links_and_wrong_root_rejected(self):
        for index, name in enumerate(("zlib-1.4/link", "../escape", "unexpected/file")):
            archive = self.root / ("zlib" + str(index) + ".tgz")
            with tarfile.open(archive, "w:gz") as output:
                entry = tarfile.TarInfo(name)
                if index == 0:
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = "/etc/passwd"
                    output.addfile(entry)
                else:
                    entry.size = 4
                    output.addfile(entry, io.BytesIO(b"data"))
            with self.subTest(name=name), self.assertRaises(P.PublicationError):
                P.safe_extract_zlib(archive, self.root / ("tar" + str(index)))

    def test_recipe_outputs_cannot_change(self):
        kit = self.root / "recipe"
        kit.mkdir()
        recipe = {
            "schema": 1, "product": "VELTRIS", "version": "1.0.0",
            "outputs": list(copy.deepcopy(P.OUTPUTS)), "checksumFile": P.CHECKSUM,
            "compression": {"zlibRuntime": "1.4"},
        }
        path = kit / "recipe.json"
        path.write_text(json.dumps(recipe))
        P.validate_recipe(kit)
        recipe["outputs"][0]["sha256"] = "0" * 64
        path.write_text(json.dumps(recipe))
        with self.assertRaises(P.PublicationError):
            P.validate_recipe(kit)

    def test_subprocess_environment_excludes_all_credentials_and_injection(self):
        source = {
            "PATH": "/usr/bin", "HOME": "/home/runner", "LANG": "C.UTF-8",
            "GITHUB_TOKEN": "secret", "GH_TOKEN": "secret", "ACTIONS_RUNTIME_TOKEN": "secret",
            "AWS_SECRET_ACCESS_KEY": "secret", "PYTHONPATH": "/untrusted",
            "PYTHONSTARTUP": "/untrusted", "LD_PRELOAD": "/untrusted.so", "LD_LIBRARY_PATH": "/untrusted",
        }
        result = P.child_environment(source)
        self.assertEqual(result["HOME"], source["HOME"])
        self.assertEqual(set(result), {"PATH", "HOME", "LANG", "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED"})
        self.assertNotIn("secret", result.values())


class FakeGitHub:
    prefix = "/repos/" + P.REPOSITORY
    commit = "a" * 40

    def __init__(self):
        self.release = None
        self.assets = []
        self.calls = []
        self.uploads = []
        self.fail_upload = None
        self.bad_digest = None
        self.move_head = False
        self.head_reads = 0
        self.tag = None

    def request(self, method, path, body=None, allow_missing=False):
        self.calls.append((method, path, copy.deepcopy(body)))
        if path == self.prefix:
            return {"full_name": P.REPOSITORY, "default_branch": "main"}
        if path.endswith("/git/ref/heads/main"):
            self.head_reads += 1
            sha = "b" * 40 if self.move_head and self.head_reads > 1 else self.commit
            return {"object": {"type": "commit", "sha": sha}}
        if "/git/ref/tags/" in path:
            return copy.deepcopy(self.tag)
        if path.startswith(self.prefix + "/releases?"):
            return [] if self.release is None else [copy.deepcopy(self.release)]
        if method == "POST" and path.endswith("/releases"):
            if body["draft"] is not True:
                raise AssertionError("Creation must be a draft")
            self.release = {"id": 7, **copy.deepcopy(body)}
            return copy.deepcopy(self.release)
        if method == "GET" and "/releases/7/assets?" in path:
            return copy.deepcopy(self.assets)
        if method == "GET" and "/releases/assets/" in path:
            identity = int(path.rsplit("/", 1)[-1])
            return copy.deepcopy(next(item for item in self.assets if item["id"] == identity))
        if method == "PATCH" and path.endswith("/releases/7"):
            self.release.update(copy.deepcopy(body))
            return copy.deepcopy(self.release)
        raise AssertionError("Unexpected offline API operation: " + method + " " + path)

    def upload(self, release_id, path, record):
        self.uploads.append(record["name"])
        if record["name"] == self.fail_upload:
            raise P.PublicationError("Simulated interrupted upload")
        asset = {
            "id": 100 + len(self.assets), "name": record["name"], "size": record["size"],
            "state": "uploaded", "digest": "sha256:" + record["sha256"],
        }
        if record["name"] == self.bad_digest:
            asset["digest"] = "sha256:" + "0" * 64
        self.assets.append(asset)
        return copy.deepcopy(asset)

    def seed(self, request, records, draft=True):
        self.release = {"id": 7, "name": P.TITLE, "tag_name": P.TAG,
                        "body": P.release_body(request), "draft": draft, "prerelease": False}
        self.assets = [{"id": 100 + index, "name": item["name"], "size": item["size"],
                        "state": "uploaded", "digest": "sha256:" + item["sha256"]}
                       for index, item in enumerate(records)]


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.outputs = self.root / "outputs"
        self.outputs.mkdir()
        self.extras = self.root / "extras"
        self.extras.mkdir()
        data = (b"reviewed setup", b"reviewed update", b"checksums\n")
        self.records = tuple(record(item["name"], content) for item, content in zip((*P.OUTPUTS, P.CHECKSUM), data))
        for item, content in zip(self.records, data):
            (self.outputs / item["name"]).write_bytes(content)
        for name, value in (("OUTPUTS", self.records[:2]), ("CHECKSUM", self.records[2])):
            fixture = patch.object(P, name, value)
            fixture.start()
            self.addCleanup(fixture.stop)
        self.request = request()
        self.api = FakeGitHub()
        quiet = patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)

    def publish(self):
        return P.publish_release(self.api, self.request, self.outputs, self.extras, self.api.commit)

    def patches(self):
        return [call for call in self.api.calls if call[0] == "PATCH"]

    def test_create_draft_then_verify_both_assets_then_publish(self):
        release, assets = self.publish()
        self.assertFalse(release["draft"])
        self.assertEqual(set(assets), {item["name"] for item in self.records[:2]})
        self.assertEqual(len(self.api.uploads), 2)
        self.assertEqual(len(self.patches()), 1)
        mutation = next(call for call in self.api.calls if call[0] == "POST")
        self.assertTrue(mutation[2]["draft"])

    def test_matching_draft_assets_are_reused_without_clobber(self):
        self.api.seed(self.request, self.records[:1])
        self.publish()
        self.assertEqual(self.api.uploads, [self.records[1]["name"]])
        self.assertEqual(len(self.patches()), 1)

    def test_resumed_draft_uses_current_main_without_rewriting_existing_tags(self):
        self.api.seed(self.request, self.records[:2])
        self.api.release["target_commitish"] = "b" * 40
        release, _assets = self.publish()
        self.assertEqual(release["target_commitish"], self.api.commit)
        self.assertEqual(self.api.uploads, [])
        self.api = FakeGitHub()
        self.api.seed(self.request, self.records[:2])
        self.api.tag = {"object": {"type": "commit", "sha": "b" * 40}}
        with self.assertRaises(P.PublicationError):
            self.publish()
        self.assertEqual(self.patches(), [])

    def test_mismatching_or_unexpected_existing_asset_is_never_overwritten(self):
        for variant in ("digest", "unknown"):
            with self.subTest(variant=variant):
                self.api = FakeGitHub()
                self.api.seed(self.request, self.records[:1])
                if variant == "digest":
                    self.api.assets[0]["digest"] = "sha256:" + "0" * 64
                else:
                    self.api.assets[0]["name"] = "foreign.txt"
                with self.assertRaises(P.PublicationError):
                    self.publish()
                self.assertEqual(self.api.uploads, [])
                self.assertEqual(self.patches(), [])
                self.assertTrue(self.api.release["draft"])

    def test_interrupted_or_digest_mismatching_upload_leaves_draft(self):
        for variant in ("network", "digest"):
            with self.subTest(variant=variant):
                self.api = FakeGitHub()
                if variant == "network":
                    self.api.fail_upload = self.records[1]["name"]
                else:
                    self.api.bad_digest = self.records[1]["name"]
                with self.assertRaises(P.PublicationError):
                    self.publish()
                self.assertTrue(self.api.release["draft"])
                self.assertEqual(self.patches(), [])

    def test_missing_api_digest_is_not_accepted(self):
        self.api.seed(self.request, self.records[:1])
        self.api.assets[0]["digest"] = None
        with patch.object(P.time, "sleep"), self.assertRaises(P.PublicationError):
            self.publish()
        self.assertEqual(self.api.uploads, [])
        self.assertEqual(self.patches(), [])

    def test_published_matching_release_is_a_read_only_no_op(self):
        self.api.seed(self.request, self.records[:2], draft=False)
        release, _assets = self.publish()
        self.assertFalse(release["draft"])
        self.assertEqual(self.api.uploads, [])
        self.assertEqual(self.patches(), [])

    def test_incomplete_published_release_is_not_modified(self):
        self.api.seed(self.request, self.records[:1], draft=False)
        with self.assertRaises(P.PublicationError):
            self.publish()
        self.assertEqual(self.api.uploads, [])
        self.assertEqual(self.patches(), [])

    def test_changed_local_output_stops_before_api_side_effects(self):
        (self.outputs / self.records[0]["name"]).write_bytes(b"tampered")
        with self.assertRaises(P.PublicationError):
            self.publish()
        self.assertEqual(self.api.calls, [])

    def test_foreign_draft_and_moving_default_head_stop_publication(self):
        self.api.seed(self.request, [])
        self.api.release["body"] = "Unrelated draft"
        with self.assertRaises(P.PublicationError):
            self.publish()
        self.assertEqual(self.api.uploads, [])
        self.api = FakeGitHub()
        self.api.move_head = True
        with self.assertRaises(P.PublicationError):
            self.publish()
        self.assertTrue(self.api.release["draft"])
        self.assertEqual(self.patches(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
