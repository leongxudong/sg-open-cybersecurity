#!/usr/bin/env python3
"""Verify a real restic binary by backing up and restoring synthetic files."""
import argparse
import hashlib
import json
import os
import secrets
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree(path):
    return {p.relative_to(path).as_posix(): digest(p) for p in path.rglob("*") if p.is_file()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path, help="Path to an independently verified restic binary")
    p.add_argument("--evidence", type=Path, required=True)
    args = p.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="sgcyber-restic-") as tmp:
        base = Path(tmp)
        source, restore, repo = base / "source", base / "restore", base / "repo"
        source.mkdir()
        (source / "nested").mkdir()
        (source / "hello.txt").write_text("SG Cybersecurity synthetic backup test\n")
        (source / "nested" / "bytes.bin").write_bytes(bytes(range(256)))
        expected = tree(source)
        # Do not inherit a repository URL, external credentials or password commands.
        env = {k:v for k,v in os.environ.items() if not k.startswith(("RESTIC_", "AWS_", "AZURE_", "GOOGLE_", "B2_"))}
        env.update(RESTIC_REPOSITORY=str(repo), RESTIC_PASSWORD=secrets.token_urlsafe(32),
                   RESTIC_CACHE_DIR=str(base / "cache"))

        def run(*cmd):
            return subprocess.run([str(binary), *cmd], check=True, env=env,
                                  capture_output=True, text=True, timeout=120).stdout

        version = run("version").strip()
        run("init")
        run("backup", str(source), "--tag", "sgcyber-smoke")
        snapshots = json.loads(run("snapshots", "--json", "--tag", "sgcyber-smoke"))
        if len(snapshots) != 1:
            raise RuntimeError("Expected exactly one synthetic snapshot")
        # Restore into an isolated tree; absolute backup paths are preserved under target.
        run("check")
        run("restore", snapshots[0]["id"], "--target", str(restore))
        restored_source = restore / source.relative_to(source.anchor)
        actual = tree(restored_source)
        if actual != expected:
            raise RuntimeError("Restored content does not match the source")
        report = {"module":"restic", "version":version, "binary_sha256":digest(binary),
                  "time_utc":datetime.now(timezone.utc).isoformat(), "synthetic":True,
                  "checks":{"repository_initialized":True,"snapshot_created":True,
                            "repository_check_passed":True,"restored_bytes_match":True},
                  "file_count":len(expected), "file_sha256":expected,
                  "limits":"Synthetic two-file recovery test; not production backup coverage."}
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(report, indent=2) + "\n")
        print("PASS: restic initialized repository, backed up, checked, restored and verified two files.")


if __name__ == "__main__":
    main()
