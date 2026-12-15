#!/usr/bin/env python3
"""Publish only the reviewed, byte-identical VELTRIS 1.0.0 artifacts.

The three workflow phases deliberately separate authenticated transport from
execution of the pinned reconstruction kit. No Windows executable is run here.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import ssl
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile


REPOSITORY = "VitoWolf/VELTRIS-Downloads"
DEFAULT_BRANCH = "main"
TAG = "v1.0.0"
TITLE = "VELTRIS 1.0.0"
API_VERSION = "2026-03-10"
MIB = 1024 * 1024
MAX_KIT = 32 * MIB
MAX_UNPACKED = 64 * MIB
MAX_PART = MIB
MAX_ENTRIES = 4096
KIT = {
    "size": 16096063,
    "sha256": "4c39e44e8f9d0e0fb1f20991d4af1558dc2185298605243a568b75c3583a5e37",
}
OUTPUTS = (
    {
        "name": "VELTRIS-Setup-1.0.0.exe",
        "size": 538797568,
        "sha256": "0f93dbd060b5903771bbb9556e187dedbf75e4faa4a75fa08f70be45c8392a39",
    },
    {
        "name": "VELTRIS-1.0.0.veltris-update",
        "size": 531107697,
        "sha256": "5b34f3a7ec70d496d890e40c741165865c683818a3ddbb5c468aefd60084971d",
    },
)
CHECKSUM = {
    "name": "SHA256SUMS.txt",
    "size": 185,
    "sha256": "c2d7005e920a3623902d36b352132405fe5d5d60cfdb046a3c2286df3ae12ca4",
}
ZLIB_URL = "https://zlib.net/fossils/zlib-1.4.tar.gz"
ZLIB_SHA256 = "02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584"
DEFAULT_BODY = (
    "VELTRIS 1.0.0\n\n"
    "- Installer Windows completo con i componenti inclusi.\n"
    "- Pacchetto di aggiornamento firmato per le installazioni esistenti.\n\n"
    "I file allegati corrispondono byte per byte agli artefatti verificati. "
    "Il feed degli aggiornamenti viene pubblicato separatamente, dopo la "
    "verifica di questa release."
)


class PublicationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PublicationError(message)


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def parse_json(raw):
    def reject_constant(_value):
        raise PublicationError("Non-finite JSON value")
    try:
        return json.loads(raw, object_pairs_hook=no_duplicate_keys,
                          parse_constant=reject_constant)
    except (ValueError, UnicodeError) as error:
        raise PublicationError("Invalid JSON") from error


def integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def digest(value, length=64):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{" + str(length) + "}", value) is not None


def validate_blob(record):
    require(isinstance(record, dict) and set(record) == {"blob_sha", "size", "sha256"},
            "Invalid blob record")
    require(digest(record["blob_sha"], 40) and digest(record["sha256"]), "Invalid blob digest")
    require(integer(record["size"], 1, MAX_PART), "Blob exceeds the 1 MiB part limit")


def validate_request(raw):
    require(isinstance(raw, str) and len(raw.encode("utf-8")) <= 65535, "Input exceeds 65535 bytes")
    request = parse_json(raw)
    require(isinstance(request, dict) and
            {"schema", "kit"} <= set(request) <= {"schema", "kit", "body", "extra_assets"},
            "Invalid release request fields")
    require(type(request["schema"]) is int and request["schema"] == 1, "Unsupported input schema")
    kit = request["kit"]
    require(isinstance(kit, dict) and set(kit) == {"size", "sha256", "parts"}, "Invalid kit fields")
    require(integer(kit["size"], 1, MAX_KIT) and digest(kit["sha256"]), "Invalid kit size/digest")
    require({key: kit[key] for key in KIT} == KIT, "Kit is not the reviewed VELTRIS 1.0.0 kit")
    require(isinstance(kit["parts"], list) and 1 <= len(kit["parts"]) <= 64, "Invalid part count")
    for part in kit["parts"]:
        validate_blob(part)
    require(sum(part["size"] for part in kit["parts"]) == kit["size"], "Part sizes do not equal kit size")
    body = request.get("body", DEFAULT_BODY)
    require(isinstance(body, str) and len(body.encode("utf-8")) <= 12000 and
            all(ord(char) >= 32 or char in "\n\t" for char in body), "Invalid release notes")
    extras = request.get("extra_assets", [])
    require(isinstance(extras, list) and len(extras) <= 8, "At most eight text assets are allowed")
    names = {item["name"].casefold() for item in (*OUTPUTS, CHECKSUM)}
    for extra in extras:
        require(isinstance(extra, dict) and set(extra) == {"name", "blob_sha", "size", "sha256"},
                "Invalid extra asset fields")
        name = extra["name"]
        require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.(md|txt|json)", name),
                "Extra assets must have simple .md, .txt or .json filenames")
        require(".." not in name and name.casefold() not in names, "Duplicate or reserved asset name")
        names.add(name.casefold())
        validate_blob({key: extra[key] for key in ("blob_sha", "size", "sha256")})
    return {"schema": 1, "kit": kit, "body": body, "extra_assets": extras}


def request_identity(request):
    canonical = json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def file_hash(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for data in iter(lambda: stream.read(MIB), b""):
            result.update(data)
    return result.hexdigest()


def checked_file(path, record):
    require(not path.is_symlink() and path.is_file(), "Missing or nonregular file: " + path.name)
    info = path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_size == record["size"],
            "File size mismatch: " + path.name)
    require(file_hash(path) == record["sha256"], "File SHA-256 mismatch: " + path.name)
    return path


def safe_path(name):
    require(isinstance(name, str) and 0 < len(name) <= 240 and name.isascii() and
            all(32 <= ord(char) < 127 for char in name), "Invalid archive path")
    path = PurePosixPath(name)
    require(not path.is_absolute() and str(path) == name and
            not any(part in ("", ".", "..") for part in name.split("/")) and
            not any(char in name for char in "\\:\x00") and len(path.parts) <= 16,
            "Unsafe archive path")
    return path.parts


def safe_extract_zip(archive_path, destination):
    require(not destination.exists() and not destination.is_symlink(), "Kit directory already exists")
    with zipfile.ZipFile(archive_path) as archive:
        entries = archive.infolist()
        require(0 < len(entries) <= MAX_ENTRIES, "Kit contains too many entries")
        total, names, records = 0, set(), []
        for entry in entries:
            parts = safe_path(entry.orig_filename)
            require(entry.filename == entry.orig_filename and not entry.is_dir(), "Kit entries must be files")
            mode = entry.external_attr >> 16
            require(stat.S_IFMT(mode) in (0, stat.S_IFREG) and mode & 0o7777 == 0o644,
                    "Kit contains a nonregular or executable entry")
            require(not entry.flag_bits & 1 and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                    "Unsupported/encrypted ZIP entry")
            require(0 <= entry.file_size <= MAX_KIT, "Kit entry exceeds size limit")
            key = entry.filename.casefold()
            require(key not in names, "Duplicate ZIP path")
            names.add(key)
            total += entry.file_size
            require(total <= MAX_UNPACKED, "Kit exceeds unpacked size limit")
            records.append((entry, parts))
        require(not any("/".join(parts[:index]).casefold() in names
                        for _entry, parts in records for index in range(1, len(parts))),
                "Conflicting ZIP file/directory paths")
        destination.mkdir(mode=0o700)
        for entry, parts in records:
            target = destination.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            count = 0
            with archive.open(entry) as source, target.open("xb") as output:
                for data in iter(lambda: source.read(MIB), b""):
                    count += len(data)
                    require(count <= entry.file_size, "ZIP entry exceeds declared size")
                    output.write(data)
            require(count == entry.file_size, "Truncated ZIP entry")
            target.chmod(0o644)


def safe_extract_zlib(archive_path, destination):
    require(not destination.exists() and not destination.is_symlink(), "zlib directory already exists")
    destination.mkdir(mode=0o700)
    total, names = 0, set()
    with tarfile.open(archive_path, "r:gz") as archive:
        for index, entry in enumerate(archive):
            require(index < 10000 and (entry.isdir() or entry.isreg()), "Unsupported zlib TAR entry")
            name = entry.name.rstrip("/") if entry.isdir() else entry.name
            parts = safe_path(name)
            require(parts[0] == "zlib-1.4" and name.casefold() not in names, "Unexpected zlib path")
            names.add(name.casefold())
            require(0 <= entry.size <= 32 * MIB, "zlib entry exceeds size limit")
            total += entry.size
            require(total <= 128 * MIB, "zlib exceeds unpacked size limit")
            target = destination.joinpath(*parts)
            if entry.isdir():
                target.mkdir(parents=True, exist_ok=True, mode=0o700)
                continue
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            count = 0
            with archive.extractfile(entry) as source, target.open("xb") as output:
                for data in iter(lambda: source.read(MIB), b""):
                    count += len(data)
                    require(count <= entry.size, "zlib entry exceeds declared size")
                    output.write(data)
            require(count == entry.size, "Truncated zlib entry")
            target.chmod(0o755 if entry.mode & 0o111 else 0o644)
    source = destination / "zlib-1.4"
    require((source / "configure").is_file(), "zlib configure script is missing")
    return source


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, _request, _file, _code, _message, _headers, _url):
        return None


def bounded_read(stream, limit):
    raw = stream.read(limit + 1)
    require(len(raw) <= limit, "HTTP response exceeds limit")
    return raw


class GitHub:
    def __init__(self, token):
        require(isinstance(token, str) and token and "\n" not in token and "\r" not in token,
                "GITHUB_TOKEN is required for this phase")
        self.token = token
        self.prefix = "/repos/" + REPOSITORY
        self.opener = urllib.request.build_opener(NoRedirect())

    def headers(self):
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + self.token,
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "VELTRIS-verified-release/1.0.0",
        }

    def request(self, method, path, body=None, allow_missing=False):
        require(path == self.prefix or path.startswith(self.prefix + "/"), "API outside allowed repository")
        require(method in ("GET", "POST", "PATCH"), "Unsupported API method")
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        headers = self.headers()
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request("https://api.github.com" + path, data=data,
                                         headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=60) as response:
                require(response.status in (200, 201), "Unexpected GitHub API status")
                return parse_json(bounded_read(response, 4 * MIB))
        except urllib.error.HTTPError as error:
            if allow_missing and error.code == 404:
                error.close()
                return None
            status = error.code
            error.close()
            raise PublicationError("GitHub API " + method + " failed with HTTP " + str(status)) from None

    def blob(self, record):
        item = self.request("GET", self.prefix + "/git/blobs/" + record["blob_sha"])
        require(isinstance(item, dict) and item.get("encoding") == "base64" and
                item.get("sha") == record["blob_sha"] and item.get("size") == record["size"] and
                isinstance(item.get("content"), str), "Git blob metadata mismatch")
        try:
            content = base64.b64decode(item["content"].replace("\n", "").replace("\r", ""), validate=True)
        except (ValueError, UnicodeError) as error:
            raise PublicationError("Invalid blob encoding") from error
        require(len(content) == record["size"] and hashlib.sha256(content).hexdigest() == record["sha256"],
                "Git blob size/SHA-256 mismatch")
        git_sha = hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest()
        require(git_sha == record["blob_sha"], "Canonical Git blob SHA mismatch")
        return content

    def upload(self, release_id, path, record):
        require(integer(release_id, 1, 2**63 - 1), "Invalid release ID")
        checked_file(path, record)
        route = self.prefix + "/releases/" + str(release_id) + "/assets?" + urllib.parse.urlencode({"name": record["name"]})
        connection = http.client.HTTPSConnection("uploads.github.com", timeout=1800, context=ssl.create_default_context())
        try:
            connection.putrequest("POST", route)
            for name, value in self.headers().items():
                connection.putheader(name, value)
            connection.putheader("Content-Type", "application/octet-stream")
            connection.putheader("Content-Length", str(record["size"]))
            connection.endheaders()
            count, sha = 0, hashlib.sha256()
            with path.open("rb") as stream:
                for data in iter(lambda: stream.read(MIB), b""):
                    count += len(data)
                    require(count <= record["size"], "Local asset grew during upload")
                    sha.update(data)
                    connection.send(data)
            require(count == record["size"] and sha.hexdigest() == record["sha256"],
                    "Local asset changed during upload")
            response = connection.getresponse()
            require(response.status == 201, "GitHub asset upload failed with HTTP " + str(response.status))
            return parse_json(bounded_read(response, 2 * MIB))
        finally:
            connection.close()


def authenticated_context(api, commit):
    repository = api.request("GET", api.prefix)
    require(repository.get("full_name") == REPOSITORY and repository.get("default_branch") == DEFAULT_BRANCH,
            "Unexpected repository or default branch")
    reference = api.request("GET", api.prefix + "/git/ref/heads/" + DEFAULT_BRANCH)
    require(reference.get("object", {}).get("type") == "commit" and
            reference.get("object", {}).get("sha") == commit,
            "The workflow commit is no longer the default branch HEAD; dispatch the current main workflow")


def fetch(api, request, work, commit):
    authenticated_context(api, commit)
    require(not work.exists() and not work.is_symlink(), "Work directory already exists")
    work.mkdir(mode=0o700)
    (work / "request.sha256").write_text(request_identity(request), encoding="ascii")
    archive_path = work / "kit.zip"
    with archive_path.open("xb") as output:
        for index, part in enumerate(request["kit"]["parts"], 1):
            output.write(api.blob(part))
            print("Verified kit part", index, "of", len(request["kit"]["parts"]), flush=True)
    checked_file(archive_path, KIT)
    extras = work / "extras"
    extras.mkdir(mode=0o700)
    for record in request["extra_assets"]:
        content = api.blob(record)
        try:
            text = content.decode("utf-8")
        except UnicodeError as error:
            raise PublicationError("Extra asset must contain UTF-8 text") from error
        require("\0" not in text, "Extra asset is not plain text")
        with (extras / record["name"]).open("xb") as output:
            output.write(content)
    print("Pinned reconstruction kit and requested text assets verified.", flush=True)


def validate_recipe(kit):
    path = kit / "recipe.json"
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 2 * MIB, "Missing/oversized recipe")
    recipe = parse_json(path.read_bytes())
    require(recipe.get("schema") == 1 and recipe.get("product") == "VELTRIS" and recipe.get("version") == "1.0.0",
            "Unexpected reconstruction recipe")
    records = recipe.get("outputs")
    require(isinstance(records, list) and len(records) == 2, "Recipe must produce exactly two binaries")
    actual = []
    for item in records:
        require(isinstance(item, dict) and all(key in item for key in ("name", "size", "sha256")), "Malformed output record")
        actual.append({key: item[key] for key in ("name", "size", "sha256")})
    require(sorted(actual, key=lambda item: item["name"]) == sorted(OUTPUTS, key=lambda item: item["name"]),
            "Recipe final outputs differ from pinned artifacts")
    require(recipe.get("checksumFile") == CHECKSUM, "Recipe checksum output differs from pinned artifact")
    require(recipe.get("compression", {}).get("zlibRuntime") == "1.4", "Unexpected zlib version")


def child_environment(source=None):
    source = os.environ if source is None else source
    # Explicit allowlist: GH/GITHUB/ACTIONS/cloud credentials, Python injection
    # variables and inherited dynamic-loader settings never enter subprocesses.
    allowed = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TMP", "TEMP")
    result = {key: source[key] for key in allowed if key in source}
    result.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"})
    return result


def download_zlib(path):
    request = urllib.request.Request(ZLIB_URL, headers={"User-Agent": "VELTRIS-verified-release/1.0.0"})
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=120) as response:
            require(response.status == 200, "Unexpected zlib HTTP status")
            data = bounded_read(response, 16 * MIB)
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        raise PublicationError("zlib download failed with HTTP " + str(status)) from None
    require(hashlib.sha256(data).hexdigest() == ZLIB_SHA256, "Pinned zlib archive SHA-256 mismatch")
    with path.open("xb") as output:
        output.write(data)


def verify_outputs(directory):
    require(directory.is_dir() and not directory.is_symlink(), "Missing reconstruction outputs")
    require({path.name for path in directory.iterdir()} == {item["name"] for item in (*OUTPUTS, CHECKSUM)},
            "Unexpected reconstruction output files")
    for record in (*OUTPUTS, CHECKSUM):
        checked_file(directory / record["name"], record)


def rebuild(request, work):
    checked_file(work / "kit.zip", KIT)
    kit = work / "kit"
    safe_extract_zip(work / "kit.zip", kit)
    validate_recipe(kit)
    archive = work / "zlib-1.4.tar.gz"
    download_zlib(archive)
    source = safe_extract_zlib(archive, work / "zlib-source")
    prefix = work / "zlib-install"
    environment = child_environment()
    subprocess.run(["/bin/sh", "./configure", "--prefix=" + str(prefix)], cwd=source, env=environment,
                   check=True, timeout=120)
    subprocess.run(["make", "-j2"], cwd=source, env=environment, check=True, timeout=600)
    subprocess.run(["make", "install"], cwd=source, env=environment, check=True, timeout=120)
    library = prefix / "lib" / "libz.so.1.4"
    require(library.is_file() and not library.is_symlink(), "Built zlib shared library is missing")
    environment["LD_PRELOAD"] = str(library)
    probe = subprocess.run([sys.executable, "-c", "import zlib; print(zlib.ZLIB_RUNTIME_VERSION)"],
                           env=environment, check=True, capture_output=True, text=True, timeout=30)
    require(probe.stdout.strip() == "1.4", "Python did not load the pinned zlib runtime")
    subprocess.run([sys.executable, str(kit / "reconstruct.py"), "--out", str(work / "outputs")],
                   cwd=kit, env=environment, check=True, timeout=3600)
    verify_outputs(work / "outputs")
    print("Both final binaries and SHA256SUMS.txt match the approved bytes.", flush=True)


def release_body(request):
    return request["body"].rstrip() + "\n\n<!-- veltris-verified-v1:" + request_identity(request) + " -->"


def paginated(api, route, maximum_pages=10):
    results = []
    for page in range(1, maximum_pages + 1):
        items = api.request("GET", route + "?per_page=100&page=" + str(page))
        require(isinstance(items, list), "Unexpected GitHub list response")
        results.extend(items)
        if len(items) < 100:
            return results
    raise PublicationError("GitHub list exceeds bounded pagination limit")


def asset_id(asset):
    require(isinstance(asset, dict) and integer(asset.get("id"), 1, 2**63 - 1), "Invalid release asset ID")
    return asset["id"]


def verified_asset(api, asset, record):
    for attempt in range(9):
        identity = asset_id(asset)
        require(asset.get("name") == record["name"] and asset.get("size") == record["size"],
                "Existing/uploaded asset has a different name or size; no asset was overwritten")
        value = asset.get("digest")
        if value is not None:
            require(asset.get("state") == "uploaded" and value == "sha256:" + record["sha256"],
                    "GitHub release asset digest/state mismatch; no asset was overwritten")
            return asset
        require(attempt < 8, "GitHub has not exposed a SHA-256 digest; release remains a draft")
        time.sleep(2)
        asset = api.request("GET", api.prefix + "/releases/assets/" + str(identity))
    raise AssertionError("Unreachable")


def existing_assets(api, release_id, expected):
    assets = paginated(api, api.prefix + "/releases/" + str(release_id) + "/assets", maximum_pages=2)
    names, result = set(), {}
    for asset in assets:
        name = asset.get("name")
        require(name in expected and name not in names, "Unexpected/duplicate release asset; nothing will be replaced")
        names.add(name)
        result[name] = verified_asset(api, asset, expected[name])
    return result


def check_existing_tag(api, commit):
    tag = api.request("GET", api.prefix + "/git/ref/tags/" + TAG, allow_missing=True)
    require(tag is None or (tag.get("object", {}).get("type") == "commit" and
                           tag.get("object", {}).get("sha") == commit),
            "Existing tag points to another commit; no tag will be changed")


def publish_release(api, request, directory, extras_directory, commit):
    # Rehash bytes in the authenticated phase; no output state from a child
    # process is accepted as evidence that the final files are valid.
    verify_outputs(directory)
    expected = {item["name"]: item for item in (*OUTPUTS, *request["extra_assets"])}
    files = {item["name"]: directory / item["name"] for item in OUTPUTS}
    for item in request["extra_assets"]:
        files[item["name"]] = checked_file(extras_directory / item["name"], item)
    authenticated_context(api, commit)
    matches = [item for item in paginated(api, api.prefix + "/releases") if item.get("tag_name") == TAG]
    require(len(matches) <= 1, "Multiple releases use the target tag")
    if matches:
        release = matches[0]
        require(release.get("name") == TITLE and release.get("body") == release_body(request) and
                release.get("prerelease") is False and type(release.get("draft")) is bool,
                "An unrelated release already uses this tag; nothing was changed")
    else:
        check_existing_tag(api, commit)
        release = api.request("POST", api.prefix + "/releases", {
            "tag_name": TAG, "target_commitish": commit, "name": TITLE,
            "body": release_body(request), "draft": True, "prerelease": False,
        })
        require(release.get("draft") is True, "New release was not created as a draft")
    release_id = release.get("id")
    require(integer(release_id, 1, 2**63 - 1), "Invalid release ID")
    current = existing_assets(api, release_id, expected)
    if release["draft"] is False:
        require(set(current) == set(expected), "Published release is incomplete; no asset was changed")
        return release, current
    for name, record in expected.items():
        if name not in current:
            print("Uploading verified asset:", name, flush=True)
            current[name] = verified_asset(api, api.upload(release_id, files[name], record), record)
    current = existing_assets(api, release_id, expected)
    require(set(current) == set(expected), "Release asset set is incomplete; draft retained")
    # A moving default branch must never trigger a request for broader workflow
    # permissions. The operator can dispatch again at the current main commit.
    authenticated_context(api, commit)
    check_existing_tag(api, commit)
    release = api.request("PATCH", api.prefix + "/releases/" + str(release_id),
                          {"draft": False, "prerelease": False, "make_latest": "true",
                           "target_commitish": commit})
    require(release.get("draft") is False and release.get("tag_name") == TAG, "Publication status not confirmed")
    current = existing_assets(api, release_id, expected)
    require(set(current) == set(expected), "Published release asset verification failed")
    return release, current


def write_receipt(work, release, assets):
    url = "https://github.com/" + REPOSITORY + "/releases/tag/" + TAG
    receipt = {
        "repository": REPOSITORY, "tag": TAG, "release_id": release["id"],
        "url": url, "draft": release["draft"],
        "assets": [{key: value[key] for key in ("id", "name", "size", "digest", "state")}
                   for _name, value in sorted(assets.items())],
    }
    (work / "publication-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print("Verified release:", url, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as output:
            output.write("## VELTRIS 1.0.0\n\nVerified release: " + url + "\n\n")
            output.write("| Asset | Bytes | SHA-256 |\n| --- | ---: | --- |\n")
            for item in receipt["assets"]:
                output.write("| " + item["name"] + " | " + str(item["size"]) + " | " +
                             item["digest"].removeprefix("sha256:") + " |\n")
            output.write("\nThe signed update feed was not modified by this workflow.\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("fetch", "rebuild", "publish"), required=True)
    arguments = parser.parse_args()
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY and
            os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
            os.environ.get("GITHUB_REF") == "refs/heads/" + DEFAULT_BRANCH,
            "Only a manual workflow on the expected repository main branch is allowed")
    commit = os.environ.get("GITHUB_SHA")
    require(digest(commit, 40), "Missing workflow commit SHA")
    request = validate_request(os.environ.get("VELTRIS_RELEASE_REQUEST"))
    runner_temp = Path(os.environ.get("RUNNER_TEMP", ""))
    require(runner_temp.is_absolute() and runner_temp.is_dir(), "RUNNER_TEMP must be an existing absolute directory")
    work = runner_temp / "veltris-publish-1.0.0"
    if arguments.phase == "fetch":
        fetch(GitHub(os.environ.get("GITHUB_TOKEN")), request, work, commit)
        return
    require(work.is_dir() and not work.is_symlink() and
            (work / "request.sha256").read_text(encoding="ascii") == request_identity(request),
            "Workflow phases do not refer to the same validated request")
    if arguments.phase == "rebuild":
        require(not os.environ.get("GITHUB_TOKEN") and not os.environ.get("GH_TOKEN"),
                "The rebuild phase must not receive a GitHub token")
        rebuild(request, work)
    else:
        release, assets = publish_release(GitHub(os.environ.get("GITHUB_TOKEN")), request,
                                         work / "outputs", work / "extras", commit)
        write_receipt(work, release, assets)


if __name__ == "__main__":
    try:
        main()
    except (PublicationError, OSError, subprocess.SubprocessError, zipfile.BadZipFile, tarfile.TarError) as error:
        print("Publication stopped:", str(error), file=sys.stderr)
        sys.exit(1)
