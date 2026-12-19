#!/usr/bin/env python3
"""Resolve and acquire cybersecurity tool sources; never execute downloaded code."""
import argparse
import bz2
import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
ID = re.compile(r"[a-z][a-z0-9-]*")
TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/+~-]{0,127}")
STABLE_TAG = re.compile(r"(?:v|release[-/])?(\d+(?:\.\d+){1,3})", re.I)
PRERELEASE = re.compile(r"(?:^|[-._/0-9])(?:rc|alpha|beta|preview|nightly|dev|snapshot|pre|ea|canary)(?:[-._/0-9]|$)", re.I)
RESTIC_FINGERPRINT = "CF8F18F2844575973F79D4E191A6868BD3F7A907"
WAZUH = {"id": "wazuh-docker", "remote": "https://github.com/wazuh/wazuh-docker.git",
         "release_strategy": "github-release-or-stable-tag", "scope": "official Docker deployment source", "core": False}


class AcquisitionError(RuntimeError):
    pass


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(data)
    return digest.hexdigest()


def atomic_json(path, value):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", delete=False) as stream:
        temp = Path(stream.name)
        try:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        except Exception:
            temp.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


@contextlib.contextmanager
def writer_lock(home):
    home.mkdir(parents=True, exist_ok=True)
    lock = home / ".writer.lock"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise AcquisitionError(f"Another writer may be active: {lock}. Remove only after confirming it is stale.") from exc
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(str(os.getpid()) + "\n")
        yield
    finally:
        lock.unlink(missing_ok=True)


def manifest(home):
    path = home / "manifest.json"
    if not path.exists():
        return {"schema": 1, "sources": {}}
    value = read_json(path)
    if value.get("schema") != 1 or not isinstance(value.get("sources"), dict):
        raise AcquisitionError("Unsupported or invalid manifest")
    return value


def upstreams():
    rows = read_json(ROOT / "catalog" / "upstreams.json")
    catalogue = read_json(ROOT / "catalog" / "tools.json")
    ids = [row["id"] for row in rows]
    if len(ids) != len(set(ids)) or set(ids) != {item["id"] for item in catalogue}:
        raise AcquisitionError("Upstream/tool catalogue mismatch")
    for row in rows + [WAZUH]:
        validate_upstream(row)
    return rows


def validate_upstream(row):
    parsed = urlsplit(row["remote"])
    if (not ID.fullmatch(row["id"]) or parsed.scheme != "https"
            or parsed.hostname not in {"github.com", "git.zx2c4.com", "git.proxmox.com"}
            or parsed.netloc != parsed.hostname or parsed.query or parsed.fragment
            or not re.fullmatch(r"/[A-Za-z0-9._/-]+", parsed.path)
            or ".." in parsed.path):
        raise AcquisitionError(f"Unapproved upstream for {row['id']}")
    strategy = row["release_strategy"]
    if strategy not in {"github-release-or-stable-tag", "stable-tag"}:
        raise AcquisitionError(f"Unsupported release strategy: {strategy}")
    if strategy.startswith("github") and (parsed.hostname != "github.com"
                                         or len(parsed.path.strip("/").split("/")) != 2):
        raise AcquisitionError("GitHub release strategy requires owner/repo")


class SafeRedirect(HTTPRedirectHandler):
    def __init__(self, hosts):
        self.hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        dest = urlsplit(newurl)
        if (dest.scheme != "https" or dest.hostname not in self.hosts
                or dest.netloc != dest.hostname):
            raise AcquisitionError("Unexpected HTTPS redirect destination")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def https_get(url, hosts, headers=None):
    dest = urlsplit(url)
    if dest.scheme != "https" or dest.hostname not in hosts or dest.netloc != dest.hostname:
        raise AcquisitionError("Unexpected HTTPS destination")
    request = Request(url, headers={"User-Agent": "sg-open-cybersecurity/0.2", **(headers or {})})
    opener = build_opener(SafeRedirect(hosts))
    return opener.open(request, timeout=60)


def latest_release(remote):
    owner_repo = urlsplit(remote).path.strip("/").removesuffix(".git")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        with https_get("https://api.github.com/repos/" + owner_repo + "/releases/latest",
                       {"api.github.com"}, headers) as response:
            data = json.loads(response.read(8 * 1024 * 1024))
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise AcquisitionError(f"GitHub release API returned HTTP {exc.code}; retry later or use a read-only token") from exc
    tag = data.get("tag_name", "")
    if (data.get("draft") or data.get("prerelease") or not TAG.fullmatch(tag)
            or PRERELEASE.search(tag)):
        raise AcquisitionError("Upstream latest release is not a safe stable release")
    return data


def git(args, timeout=120):
    # No user/global Git config, credential prompts, local file transport or worktree hooks.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_CONFIG_COUNT="2",
               GIT_CONFIG_KEY_0="protocol.file.allow", GIT_CONFIG_VALUE_0="never",
               GIT_CONFIG_KEY_1="core.hooksPath", GIT_CONFIG_VALUE_1=os.devnull)
    try:
        result = subprocess.run(["git", *args], check=True, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        raise AcquisitionError("Git operation timed out") from exc
    except (subprocess.CalledProcessError, OSError) as exc:
        raise AcquisitionError("Git operation failed; check network, upstream and Git installation") from exc
    return result.stdout


def tag_refs(raw):
    direct, peeled = {}, {}
    for line in raw.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        sha, ref = parts
        if not SHA.fullmatch(sha) or not ref.startswith("refs/tags/"):
            continue
        name = ref.removeprefix("refs/tags/")
        if name.endswith("^{}"):
            peeled[name[:-3]] = sha
        else:
            direct[name] = sha
    return {name: peeled.get(name, sha) for name, sha in direct.items()}


def stable_tag(refs):
    choices = []
    for tag, commit in refs.items():
        match = STABLE_TAG.fullmatch(tag)
        if match:
            numbers = tuple(map(int, match.group(1).split(".")))
            choices.append((numbers + (0,) * (4 - len(numbers)), tag, commit))
    if not choices:
        raise AcquisitionError("No unambiguous numeric stable tag; manual upstream review required")
    best = max(choice[0] for choice in choices)
    winners = sorted((tag, commit) for version, tag, commit in choices if version == best)
    if len({commit for _, commit in winners}) != 1:
        raise AcquisitionError("Ambiguous highest version tags; manual upstream review required")
    return winners[-1]


def resolve(row):
    validate_upstream(row)
    remote = row["remote"]
    release = latest_release(remote) if row["release_strategy"].startswith("github") else None
    if release:
        tag = release["tag_name"]
        refs = tag_refs(git(["ls-remote", "--tags", "--", remote,
                            f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"]))
        if tag not in refs:
            raise AcquisitionError("Release tag not found in remote repository")
        return {"tag": tag, "commit": refs[tag], "selection": "upstream-latest-release"}
    tag, commit = stable_tag(tag_refs(git(["ls-remote", "--tags", "--", remote])))
    return {"tag": tag, "commit": commit, "selection": "numeric-tag-candidate"}


def archive_path(home, tool_id, commit):
    if not ID.fullmatch(tool_id) or not SHA.fullmatch(commit):
        raise AcquisitionError("Unsafe archive identifier")
    return home / "sources" / tool_id / (commit + ".tar.gz")


def download_source(home, row, resolution, current):
    tag, commit = resolution["tag"], resolution["commit"]
    if not TAG.fullmatch(tag) or not SHA.fullmatch(commit):
        raise AcquisitionError("Invalid resolved tag or commit")
    dest = archive_path(home, row["id"], commit)
    dest.parent.mkdir(parents=True, exist_ok=True)
    for previous in current.get("history", []):
        if previous.get("commit") == commit and dest.is_file():
            if sha256(dest) != previous.get("sha256"):
                raise AcquisitionError("Stored archive failed integrity verification; do not reuse it")
            return {**previous, **resolution, "remote": row["remote"]}
    # A temporary bare clone has no checkout, hooks or dependency execution.
    with tempfile.TemporaryDirectory(dir=dest.parent) as work:
        bare = Path(work) / "source.git"
        temp = Path(work) / "source.tar.gz"
        git(["clone", "--bare", "--depth", "1", "--branch", tag, "--", row["remote"], str(bare)], 900)
        actual = git(["--git-dir", str(bare), "rev-parse", f"refs/tags/{tag}^{{commit}}"]).strip()
        if actual != commit:
            raise AcquisitionError("Tag moved during download; refusing to archive")
        git(["--git-dir", str(bare), "archive", "--format=tar.gz",
             "--output", str(temp), commit], 900)
        digest = sha256(temp)
        if dest.exists():
            raise AcquisitionError("Archive already exists without a verified manifest entry")
        os.replace(temp, dest)
    return {**resolution, "remote": row["remote"], "sha256": digest,
            "archive": dest.relative_to(home).as_posix(), "downloaded_at": utcnow()}


def get_state(data, row):
    return data["sources"].get(row["id"], {"current": None, "history": []})


def record(data, row, entry):
    state = get_state(data, row)
    state["history"] = [x for x in state["history"] if x["commit"] != entry["commit"]] + [entry]
    state["current"] = entry["commit"]
    data["sources"][row["id"]] = state


def select(rows, args):
    if args.all:
        return rows
    if args.core:
        return [row for row in rows if row["core"]]
    chosen = set(args.tool)
    known = {row["id"] for row in rows}
    if not chosen <= known:
        raise AcquisitionError("Unknown tool(s): " + ", ".join(sorted(chosen - known)))
    return [row for row in rows if row["id"] in chosen]


def process(home, rows, download=False):
    data = manifest(home)
    errors = 0
    for row in rows:
        try:
            resolved = resolve(row)
            state = get_state(data, row)
            previous = state.get("current")
            same = previous == resolved["commit"]
            marker = "unchanged" if same else "new" if not previous else "changed"
            print(f"{row['id']}: {resolved['tag']} {resolved['commit'][:12]} [{resolved['selection']}; {marker}]", flush=True)
            if download:
                entry = download_source(home, row, resolved, state)
                record(data, row, entry)
                atomic_json(home / "manifest.json", data)
                print("  Archived:", entry["archive"], flush=True)
        except (AcquisitionError, OSError, ValueError, KeyError) as exc:
            errors += 1
            print(f"{row['id']}: SKIPPED/FAILED: {exc}", file=sys.stderr, flush=True)
    print(f"Completed {len(rows)-errors}/{len(rows)}; {errors} skipped/failed.")
    return 1 if errors else 0


def verify(home):
    data = manifest(home)
    total = failed = 0
    for tool_id, state in data["sources"].items():
        for entry in state["history"]:
            total += 1
            path = archive_path(home, tool_id, entry["commit"])
            valid = path.is_file() and sha256(path) == entry["sha256"]
            failed += not valid
            print(f"{tool_id} {entry['tag']}: {'OK' if valid else 'FAIL'}")
    print(f"{total} archives checked; {failed} failures. Local integrity only, not publisher signature verification.")
    return 1 if failed or not total else 0


def rollback_source(home, tool_id, commit):
    data = manifest(home)
    state = data["sources"].get(tool_id, {})
    matches = [x for x in state.get("history", []) if x["commit"] == commit]
    path = archive_path(home, tool_id, commit)
    if len(matches) != 1 or not path.is_file() or sha256(path) != matches[0]["sha256"]:
        raise AcquisitionError("Requested source version is missing or corrupted")
    state["current"] = commit
    atomic_json(home / "manifest.json", data)
    print(f"Selected {tool_id} {matches[0]['tag']}; no running services changed.")


def get_asset(data, name):
    assets = [item for item in data.get("assets", []) if item.get("name") == name]
    if len(assets) != 1:
        raise AcquisitionError(f"Required release asset missing or ambiguous: {name}")
    asset = assets[0]
    parsed = urlsplit(asset["browser_download_url"])
    if (parsed.scheme != "https" or parsed.netloc != "github.com"
            or parsed.path != f"/restic/restic/releases/download/{data['tag_name']}/{name}"
            or parsed.query or parsed.fragment):
        raise AcquisitionError("Release asset URL does not match expected official path")
    return asset


def fetch_asset(data, name, dest, max_bytes):
    asset = get_asset(data, name)
    hosts = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
    written = 0
    with https_get(asset["browser_download_url"], hosts) as response, dest.open("xb") as output:
        for chunk in iter(lambda: response.read(1024 * 1024), b""):
            written += len(chunk)
            if written > max_bytes:
                raise AcquisitionError("Release asset exceeded allowed size")
            output.write(chunk)
    if asset.get("digest") and asset["digest"] != "sha256:" + sha256(dest):
        raise AcquisitionError("GitHub release asset digest mismatch")


def verify_restic_signature(checksums, signature):
    try:
        result = subprocess.run(["gpg", "--batch", "--no-auto-key-retrieve", "--status-fd", "1",
                                 "--verify", str(signature), str(checksums)], check=True,
                                text=True, capture_output=True, timeout=60)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise AcquisitionError("Cannot verify signed restic checksums; import and verify the official signing key first") from exc
    for line in result.stdout.splitlines():
        parts = line.split()
        if (len(parts) > 3 and parts[:2] == ["[GNUPG:]", "VALIDSIG"]
                and (parts[2] == RESTIC_FINGERPRINT or parts[-1] == RESTIC_FINGERPRINT)):
            return
    raise AcquisitionError("restic checksum signature did not match the pinned signing fingerprint")


def expected_checksum(path, name):
    values = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(.+)", line)
        if match and match[2] == name:
            values.append(match[1].lower())
    if len(values) != 1:
        raise AcquisitionError("Expected unique checksum missing")
    return values[0]


def install_restic(home):
    system = {"Linux": "linux", "Darwin": "darwin"}.get(platform.system())
    arch = {"x86_64": "amd64", "AMD64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine())
    if not system or not arch:
        raise AcquisitionError("restic installer currently supports Linux/macOS amd64 and arm64 only")
    release = latest_release("https://github.com/restic/restic.git")
    if not release or not re.fullmatch(r"v\d+\.\d+\.\d+", release["tag_name"]):
        raise AcquisitionError("No supported upstream restic stable release")
    version = release["tag_name"][1:]
    filename = f"restic_{version}_{system}_{arch}.bz2"
    install_dir = home / "installed" / "restic"
    install_dir.mkdir(parents=True, exist_ok=True)
    target = install_dir / f"{version}-{system}-{arch}"
    if target.exists():
        raise AcquisitionError("Version already staged; existing files will not be overwritten")
    with tempfile.TemporaryDirectory(dir=install_dir) as work:
        work = Path(work)
        checksums, signature, compressed = work / "SHA256SUMS", work / "SHA256SUMS.asc", work / filename
        fetch_asset(release, checksums.name, checksums, 1024 * 1024)
        fetch_asset(release, signature.name, signature, 1024 * 1024)
        verify_restic_signature(checksums, signature)
        expected = expected_checksum(checksums, filename)
        fetch_asset(release, filename, compressed, 100 * 1024 * 1024)
        if sha256(compressed) != expected:
            raise AcquisitionError("Signed checksum mismatch")
        stage = work / "staged"
        stage.mkdir()
        written = 0
        with bz2.open(compressed, "rb") as source, (stage / "restic").open("xb") as output:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                written += len(chunk)
                if written > 250 * 1024 * 1024:
                    raise AcquisitionError("Decompressed binary exceeded allowed size")
                output.write(chunk)
        (stage / "restic").chmod(0o700)
        shutil.copyfile(checksums, stage / checksums.name)
        shutil.copyfile(signature, stage / signature.name)
        atomic_json(stage / "receipt.json", {"version": version, "asset": filename,
                    "signed_asset_sha256": expected, "binary_sha256": sha256(stage / "restic"),
                    "signing_fingerprint": RESTIC_FINGERPRINT, "installed_at": utcnow()})
        os.rename(stage, target)
    print(f"Installed verified restic binary at {target / 'restic'}")
    print("Not executed or activated globally. Older versions retained; explicitly choose the desired binary.")


def core_plan(rows):
    print("Core installation plan (no commands executed):")
    for row in rows:
        if row["core"]:
            status = {"restic": "supported installer: install restic",
                      "wazuh": "prepare wazuh (official Docker source); manual setup"}.get(row["id"], "planned; use reviewed upstream installation instructions")
            print(f"  {row['id']}: {status}")
    print("Full core deployment is not implemented. See docs/deployment.md.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", type=Path, default=ROOT / ".sgcyber", help="Private local workspace")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    for command in ("download", "update"):
        p = sub.add_parser(command)
        group = p.add_mutually_exclusive_group(required=True)
        group.add_argument("--all", action="store_true")
        group.add_argument("--core", action="store_true")
        group.add_argument("--tool", action="append")
        if command == "update":
            p.add_argument("--download", action="store_true", help="Also archive newer resolved versions; no running services updated")
    sub.add_parser("verify")
    p = sub.add_parser("rollback")
    p.add_argument("tool")
    p.add_argument("commit")
    p = sub.add_parser("prepare")
    p.add_argument("module", choices=["wazuh"])
    p = sub.add_parser("install")
    p.add_argument("module", choices=["core", "restic"])
    p.add_argument("--plan", action="store_true", help="Show the core deployment plan without installing anything")
    args = parser.parse_args(argv)
    home = args.home.expanduser().resolve()
    try:
        rows = upstreams()
        if args.command == "list":
            for row in rows:
                print(f"{row['id']:14} {'core' if row['core'] else 'optional':8} {row['remote']}")
            return 0
        if args.command == "verify":
            return verify(home)
        if args.command == "install" and args.module == "core":
            core_plan(rows)
            return 0 if args.plan else 2
        if args.command == "install" and args.plan:
            raise AcquisitionError("--plan is currently available only for core")
        if args.command == "update" and not args.download:
            return process(home, select(rows, args))
        with writer_lock(home):
            if args.command in {"download", "update"}:
                return process(home, select(rows, args), True)
            if args.command == "prepare":
                return process(home, [WAZUH], True)
            if args.command == "rollback":
                rollback_source(home, args.tool, args.commit)
            if args.command == "install":
                install_restic(home)
        return 0
    except (AcquisitionError, OSError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
