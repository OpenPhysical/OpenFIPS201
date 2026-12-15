#!/usr/bin/env python3
"""Verified dependency cache for the source-built OpenPhysical emulator provider."""
import argparse
import base64
from email.utils import parsedate_to_datetime
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HERE = Path(__file__).resolve().parent
REPOSITORIES = {
    "central": "https://repo.maven.apache.org/maven2/",
    "javacard-pro": "https://mvn.javacard.pro/public/",
    "javacard-pro-snapshots": "https://mvn.javacard.pro/public-snapshots/",
    "javacard-pro-vendors": "https://mvn.javacard.pro/vendors/",
}
CENTRAL_MIRROR = "https://maven-central.storage-download.googleapis.com/maven2/"
SOURCE_COMMIT = "332a1b90d726ec5ed9d7d512045b3554dc1b0b33"
SDK_COMMIT = "maven:vnd.oracle:javacard-sdk:26.0"
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
MAVEN = {"path": ".toolchain/apache-maven-3.9.16-bin.zip",
         "url": "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.16/apache-maven-3.9.16-bin.zip",
         "sha256": "5af3b743dd8b876b5c45da33b676251e5f1687712644abb4ee519ca56e1d89ce", "size": 9395475}



def digest(data):
    return hashlib.sha256(data).hexdigest()


def relative_path(value):
    path = PurePosixPath(value)
    if not value or path.is_absolute() or any(p in (".", "..") for p in path.parts) or "\\" in value or ":" in value:
        raise ValueError("Unsafe artifact path")
    return path


def load_lock(path):
    lock = json.loads(Path(path).read_text())
    if lock.get("schema") != 1 or not isinstance(lock.get("artifacts"), list):
        raise ValueError("Unsupported dependency lock")
    seen = set()
    for item in lock["artifacts"]:
        name = str(relative_path(item["path"]))
        if name in seen or len(item["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in item["sha256"]):
            raise ValueError("Invalid or duplicate artifact")
        if not isinstance(item["size"], int) or not 0 <= item["size"] <= MAX_ARTIFACT_BYTES:
            raise ValueError("Artifact size exceeds the bounded profile")
        seen.add(name)
    return lock


def checked_bytes(path, item):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size != item["size"]:
        raise ValueError("Artifact is missing or has the wrong size: " + item["path"])
    data = path.read_bytes()
    if digest(data) != item["sha256"]:
        raise ValueError("Artifact digest mismatch: " + item["path"])
    return data


def confined(root, name):
    path = Path(root).joinpath(*relative_path(name).parts)
    if not path.resolve().is_relative_to(Path(root).resolve()):
        raise ValueError("Artifact path escapes cache")
    return path


def retry_delay(header, attempt):
    # Retry-After can be delta seconds or an HTTP date (RFC 9110, section 10.2.3).
    delay = 2 ** attempt + secrets.randbelow(1000) / 1000
    if header:
        try:
            requested = int(header) if header.isdecimal() else parsedate_to_datetime(header).timestamp() - time.time()
            delay = max(delay, requested)
        except (ValueError, TypeError, OverflowError):
            pass
    return delay


class RepositoryRedirect(urllib.request.HTTPRedirectHandler):
    """Validate each redirect before urllib sends the next request."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require_repository(newurl, req.full_url)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def require_repository(url, original):
    roots = (CENTRAL_MIRROR,) if original.startswith(CENTRAL_MIRROR) else tuple(REPOSITORIES.values())
    if not url.startswith(roots):
        raise ValueError("Artifact redirected outside approved origins")


def read_download(opener, target, size):
    require_repository(target, target)
    with opener.open(target, timeout=60) as response:
        require_repository(response.url, target)
        return response.read(size + 1)


class Downloader:
    """Keep a throttled Central endpoint out of the rest of this hydration."""

    def __init__(self):
        self.central = REPOSITORIES["central"]
        self.opener = urllib.request.build_opener(RepositoryRedirect())

    def fetch(self, item):
        url = item["url"]
        if not url.startswith(tuple(REPOSITORIES.values())):
            raise ValueError("Unapproved artifact origin")
        central = REPOSITORIES["central"]
        for attempt in range(4):
            target = self.central + url[len(central):] if url.startswith(central) else url
            try:
                return read_download(self.opener, target, item["size"])
            except urllib.error.HTTPError as error:
                error.close()
                if attempt == 3 or error.code not in (408, 429, 500, 502, 503, 504):
                    print(f"Download failed: HTTP {error.code} for {target}", flush=True)
                    raise
                self.retry(target, error, attempt)

    def retry(self, target, error, attempt):
        if target.startswith(REPOSITORIES["central"]):
            self.central = CENTRAL_MIRROR
            print(f"HTTP {error.code} for {target}; switching to the Central mirror", flush=True)
            return
        delay = retry_delay(error.headers.get("Retry-After"), attempt)
        if delay > 60:
            print(f"Retry-After exceeds 60 seconds for {target}", flush=True)
            raise error
        print(f"HTTP {error.code} for {target}; retrying in {delay:.1f}s", flush=True)
        time.sleep(delay)


def hydrate(lock, repository, source=None, source_repository=None, download=False):
    downloader = Downloader()
    repository = Path(repository)
    repository.mkdir(parents=True, exist_ok=True)
    for item in lock["artifacts"]:
        target = confined(repository, item["path"])
        if target.exists() or target.is_symlink():
            checked_bytes(target, item)
            continue
        if source_repository is not None:
            candidate = confined(source_repository, item["path"])
            data = checked_bytes(candidate, item)
        elif "inline" in item:
            data = base64.b64decode(item["inline"], validate=True)
        elif "vendor" in item:
            if source is None:
                raise ValueError("Vendor artifact requires the pinned source checkout")
            data = checked_bytes(confined(source, item["vendor"]), item)
        elif download and "url" in item:
            data = downloader.fetch(item)
        else:
            raise ValueError("Missing locked artifact: " + item["path"])
        if len(data) != item["size"] or digest(data) != item["sha256"]:
            raise ValueError("Hydrated artifact digest mismatch: " + item["path"])
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as temporary:
            temporary.write(data)
            temporary.flush()
            os.fsync(temporary.fileno())
            staged = Path(temporary.name)
        try:
            # No concurrent writer may replace an already published cache entry.
            os.link(staged, target)
        except FileExistsError:
            checked_bytes(target, item)
        finally:
            staged.unlink(missing_ok=True)


def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()


def source_inventory(source):
    source = Path(source)
    if git(source, "rev-parse", "HEAD") != SOURCE_COMMIT:
        raise ValueError("Unexpected provider source commit")
    names = git(source, "ls-files").splitlines() + git(source, "ls-files", "--others", "--exclude-standard").splitlines()
    result = {}
    for name in sorted(set(names)):
        path = confined(source, name)
        if path.is_file():
            if path.is_symlink():
                raise ValueError("Unexpected source symlink: " + name)
            result[name] = digest(path.read_bytes())
    return result


def capture(repository, source, destination):
    repository, source = Path(repository), Path(source)
    entries = []
    for path in sorted(repository.rglob("*")):
        if ".toolchain" in path.relative_to(repository).parts or not path.is_file() or path.suffix in (".sha1", ".sha256", ".md5", ".lastUpdated") or path.name == "resolver-status.properties":
            continue
        if path.is_symlink():
            raise ValueError("Cache symlink is not a reproducible input")
        data = path.read_bytes()
        item = {"path": path.relative_to(repository).as_posix(), "sha256": digest(data), "size": len(data)}
        if path.suffix not in (".jar", ".zip"):
            if len(data) > 4 * 1024 * 1024:
                raise ValueError("Unexpected oversized metadata")
            item["inline"] = base64.b64encode(data).decode("ascii")
        else:
            origin = path.parent / "_remote.repositories"
            records = origin.read_text().splitlines() if origin.exists() else []
            matches = []
            for record in records:
                if record.startswith("#") or ">" not in record:
                    continue
                name, repository_id = record.split(">", 1)
                repository_id = repository_id.removesuffix("=")
                candidate = path.parent / name
                if repository_id in REPOSITORIES and candidate.is_file() and digest(candidate.read_bytes()) == item["sha256"]:
                    matches.append(REPOSITORIES[repository_id] + candidate.relative_to(repository).as_posix())
            if not matches:
                raise ValueError("No pinned download origin for " + item["path"])
            item["url"] = sorted(matches)[0]
        entries.append(item)
    result = {"schema": 1, "sourceCommit": SOURCE_COMMIT, "sdkCommit": SDK_COMMIT,
              "sourceFiles": source_inventory(source), "artifacts": entries,
              "patchSha256": digest((HERE / "source.patch").read_bytes()), "maven": MAVEN, "externalInputs": []}
    Path(destination).write_text(json.dumps(result, indent=2) + "\n")


def verify_source(lock, source):
    if lock.get("sourceCommit") != SOURCE_COMMIT or lock.get("sdkCommit") != SDK_COMMIT:
        raise ValueError("Source provenance is missing or incompatible")
    if source_inventory(source) != lock["sourceFiles"]:
        raise ValueError("Provider source differs from the reviewed locked build")


def publish_file(source, target):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as temporary:
        with Path(source).open("rb") as incoming:
            shutil.copyfileobj(incoming, temporary)
        temporary.flush()
        os.fsync(temporary.fileno())
        staged = Path(temporary.name)
    try:
        os.replace(staged, target)
    finally:
        staged.unlink(missing_ok=True)


def prepare_source(lock, destination):
    destination = Path(destination)
    patch = HERE / "source.patch"
    if digest(patch.read_bytes()) != lock["patchSha256"]:
        raise ValueError("Reviewed provider patch digest mismatch")
    if destination.exists():
        verify_source(lock, destination)
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as staging:
        checkout = Path(staging) / "source"
        subprocess.run(["git", "clone", "--no-checkout", "https://github.com/martinpaljak/jcardengine.git", str(checkout)], check=True)
        subprocess.run(["git", "-C", str(checkout), "checkout", "--detach", SOURCE_COMMIT], check=True)
        subprocess.run(["git", "-C", str(checkout), "apply", str(patch)], check=True)
        verify_source(lock, checkout)
        os.rename(checkout, destination)


def build(lock, source, repository, output):
    verify_source(lock, source)
    if lock.get("maven") != MAVEN or digest((HERE / "source.patch").read_bytes()) != lock.get("patchSha256"):
        raise ValueError("Toolchain or patch provenance mismatch")
    if lock.get("externalInputs") != []:
        raise ValueError("External build input provenance mismatch")
    repository = Path(repository)
    java_home = Path(os.environ.get("JAVA_HOME", ""))
    if not java_home.is_absolute() or not (java_home / "bin/java").is_file():
        raise ValueError("An explicit Java17 JAVA_HOME is required")
    java_version = subprocess.check_output([str(java_home / "bin/java"), "-version"], stderr=subprocess.STDOUT, text=True)
    if 'version "17.' not in java_version:
        raise ValueError("The qualified emulator build requires Java17")
    return _run_locked_maven_build(lock, source, repository, output, java_home, java_version)


def _run_locked_maven_build(lock, source, repository, output, java_home, java_version):
    with tempfile.TemporaryDirectory(prefix="openphysical-jcard-build-") as temporary:
        temporary = Path(temporary)
        fresh_repository = temporary / "repository"
        # Only listed verified inputs enter this cache. Extra caller jars/POMs cannot affect resolution.
        hydrate(lock, fresh_repository, source_repository=repository)
        archive = checked_bytes(confined(repository, MAVEN["path"]), MAVEN)
        archive_path = temporary / "maven.zip"
        archive_path.write_bytes(archive)
        with zipfile.ZipFile(archive_path) as distribution:
            for entry in distribution.infolist():
                relative_path(entry.filename.rstrip("/"))
                if (entry.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError("Unexpected Maven distribution symlink")
            distribution.extractall(temporary / "toolchain")
        maven = temporary / "toolchain/apache-maven-3.9.16/bin/mvn"
        maven.chmod(0o700)
        settings = temporary / "settings.xml"
        settings.write_text('<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"/>')
        environment = dict(os.environ)
        for variable in ("MAVEN_ARGS", "MAVEN_OPTS", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "MAVEN_BASEDIR", "MAVEN_CONFIG", "MAVEN_PROJECTBASEDIR", "CI"):
            environment.pop(variable, None)
        environment["MAVEN_SKIP_RC"] = "true"
        environment["MAVEN_USER_HOME"] = str(temporary / "maven-home")
        command = [str(maven), "--offline", "-s", str(settings), "-gs", str(settings),
                   "-Dmaven.repo.local=" + str(fresh_repository),
                   "-pl", "tool", "-am",
                   "-Dtest=Scp03ResponseProtectionTest,GlobalArrayLifetimeTest",
                   "-Dsurefire.failIfNoSpecifiedTests=false", "clean", "package"]
        subprocess.run(command, cwd=source, env=environment, check=True)
        for item in lock["artifacts"]:
            if item["path"].endswith((".jar", ".zip")):
                checked_bytes(confined(fresh_repository, item["path"]), item)
        artifact = Path(source) / "tool/target/jcard.jar"
        destination = Path(output)
        provenance = {"sourceCommit": SOURCE_COMMIT, "sdkCommit": SDK_COMMIT,
                      "patchSha256": lock["patchSha256"], "mavenSha256": MAVEN["sha256"],
                      "javaVersion": java_version.strip(),
                      "lockSha256": digest(json.dumps(lock, sort_keys=True, separators=(",", ":")).encode()),
                      "artifactSha256": digest(artifact.read_bytes())}
        notices = temporary / "licenses.zip"
        with zipfile.ZipFile(notices, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            for name in sorted(lock["sourceFiles"]):
                if name == "LICENSE" or name.startswith("LICENSES/"):
                    entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    bundle.writestr(entry, (Path(source) / name).read_bytes())
        provenance["licensesSha256"] = digest(notices.read_bytes())
        staged_provenance = temporary / "provenance.json"
        staged_provenance.write_text(json.dumps(provenance, indent=2) + "\n")
        publish_file(notices, destination.with_suffix(".licenses.zip"))
        publish_file(artifact, destination)
        publish_file(staged_provenance, destination.with_suffix(".provenance.json"))


def verify_artifact(lock, artifact):
    artifact = Path(artifact)
    provenance_path = artifact.with_suffix(".provenance.json")
    if artifact.is_symlink() or not artifact.is_file() or provenance_path.is_symlink() or not provenance_path.is_file():
        raise ValueError("Qualified provider is missing; follow tools/jcardengine/README.md")
    provenance = json.loads(provenance_path.read_text())
    notices = artifact.with_suffix(".licenses.zip")
    if notices.is_symlink() or not notices.is_file() or digest(notices.read_bytes()) != provenance.get("licensesSha256"):
        raise ValueError("Provider license bundle is missing or modified")
    expected_notices = {name: sha for name, sha in lock["sourceFiles"].items()
                        if name == "LICENSE" or name.startswith("LICENSES/")}
    with zipfile.ZipFile(notices) as bundle:
        if len(bundle.namelist()) != len(expected_notices) or set(bundle.namelist()) != set(expected_notices):
            raise ValueError("Provider license inventory differs from reviewed source")
        for name, sha in expected_notices.items():
            if digest(bundle.read(name)) != sha:
                raise ValueError("Provider license content differs from reviewed source")
    expected = {"sourceCommit": SOURCE_COMMIT, "sdkCommit": SDK_COMMIT,
                "patchSha256": digest((HERE / "source.patch").read_bytes()),
                "mavenSha256": MAVEN["sha256"],
                "lockSha256": digest(json.dumps(lock, sort_keys=True, separators=(",", ":")).encode()),
                "artifactSha256": digest(artifact.read_bytes())}
    if lock.get("sourceCommit") != SOURCE_COMMIT or lock.get("sdkCommit") != SDK_COMMIT or lock.get("maven") != MAVEN or lock.get("patchSha256") != expected["patchSha256"]:
        raise ValueError("Provider lock differs from reviewed source/toolchain")
    if any(provenance.get(key) != value for key, value in expected.items()) or 'version "17.' not in provenance.get("javaVersion", ""):
        raise ValueError("Qualified provider is stale or modified; rebuild using tools/jcardengine/README.md")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("seed", "capture", "hydrate", "verify", "build", "prepare-source", "verify-artifact"))
    parser.add_argument("--repository", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--source-repository", type=Path)
    parser.add_argument("--lock", type=Path, default=HERE / "dependency-lock.json")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    if args.operation not in ("verify-artifact", "prepare-source") and args.repository is None:
        parser.error("--repository is required")
    if args.operation in ("build", "verify-artifact") and args.output is None:
        parser.error("--output is required")
    if args.operation == "capture":
        capture(args.repository, args.source, args.lock)
        return
    lock = load_lock(HERE / "snapshot-seed.json" if args.operation == "seed" else args.lock)
    if args.operation == "verify-artifact":
        verify_artifact(lock, args.output)
    elif args.operation == "prepare-source":
        prepare_source(lock, args.source)
    elif args.operation == "build":
        build(lock, args.source, args.repository, args.output)
    elif args.operation == "verify":
        verify_source(lock, args.source)
        for item in lock["artifacts"]:
            checked_bytes(confined(args.repository, item["path"]), item)
    else:
        if args.operation == "hydrate":
            lock = {"artifacts": [*lock["artifacts"], MAVEN]}
        hydrate(lock, args.repository, source=args.source, source_repository=args.source_repository,
                download=args.download)


if __name__ == "__main__":
    main()
