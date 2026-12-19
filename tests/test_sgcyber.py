"""Offline tests: no network, real third-party code, Docker, privileges or installs."""
import bz2
import contextlib
import hashlib
import importlib.util
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sgcyber.py"
spec = importlib.util.spec_from_file_location("sgcyber", SCRIPT)
sg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sg)
A, B = "a" * 40, "b" * 40
ROW = {"id": "sample", "remote": "https://github.com/example/project.git",
       "release_strategy": "github-release-or-stable-tag", "core": True}


class CatalogueTests(unittest.TestCase):
    def test_all_catalogue_tools_have_sources(self):
        rows = sg.upstreams()
        self.assertEqual(len(rows), 49)
        self.assertEqual(sum(row["core"] for row in rows), 17)

    def test_reject_unsafe_remotes(self):
        for remote in ("file:///tmp/test", "https://github.com.evil.test/a/b",
                       "https://github.com@evil.test/a/b", "https://github.com/a/../b"):
            with self.subTest(remote=remote), self.assertRaises(sg.AcquisitionError):
                sg.validate_upstream({**ROW, "remote": remote})

    def test_reject_path_traversal(self):
        with self.assertRaises(sg.AcquisitionError):
            sg.archive_path(Path("/tmp"), "../sample", A)


class ResolutionTests(unittest.TestCase):
    def test_numeric_order_ignores_prereleases_and_branches(self):
        refs = {"v1.9.1": A, "v1.10.0": B, "v2.0.0-rc1": A, "main": A}
        self.assertEqual(sg.stable_tag(refs), ("v1.10.0", B))

    def test_fail_closed_when_no_stable_tags(self):
        with self.assertRaises(sg.AcquisitionError):
            sg.stable_tag({"main": A, "v2.0.0-beta": B})

    def test_ambiguous_numeric_tags(self):
        with self.assertRaises(sg.AcquisitionError):
            sg.stable_tag({"v1.2.0": A, "1.2": B})

    def test_annotated_tag_resolves_peeled_commit(self):
        raw = f"{A}\trefs/tags/v1.2.3\n{B}\trefs/tags/v1.2.3^{{}}\n"
        self.assertEqual(sg.tag_refs(raw), {"v1.2.3": B})

    @patch.object(sg, "git")
    @patch.object(sg, "latest_release")
    def test_prefers_published_release(self, latest, git):
        latest.return_value = {"tag_name": "v1.1.0"}
        git.return_value = f"{B}\trefs/tags/v1.1.0\n"
        self.assertEqual(sg.resolve(ROW), {"tag": "v1.1.0", "commit": B,
                                          "selection": "upstream-latest-release"})

    @patch.object(sg, "git")
    @patch.object(sg, "latest_release", return_value=None)
    def test_fallback_is_labeled_candidate(self, latest, git):
        git.return_value = f"{A}\trefs/tags/v1.1.0\n"
        self.assertEqual(sg.resolve(ROW)["selection"], "numeric-tag-candidate")

    @patch.object(sg, "https_get")
    def test_prerelease_refused(self, http):
        http.return_value = io.BytesIO(json.dumps({"tag_name":"v2.0.0-rc1","prerelease":True}).encode())
        with self.assertRaises(sg.AcquisitionError):
            sg.latest_release(ROW["remote"])

    @patch.object(sg, "https_get")
    def test_hidden_prerelease_refused(self, http):
        http.return_value = io.BytesIO(json.dumps({"tag_name":"v2.0.0rc1","prerelease":False}).encode())
        with self.assertRaises(sg.AcquisitionError):
            sg.latest_release(ROW["remote"])


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / "downloads"
        self.home.mkdir()
        self.origin = Path(self.temp.name) / "origin"
        self.origin.mkdir()
        self.real_git(["init", "-q", str(self.origin)])
        self.real_git(["-C", str(self.origin), "config", "user.name", "Synthetic Fixture"])
        self.real_git(["-C", str(self.origin), "config", "user.email", "fixture@example.invalid"])
        (self.origin / "README.txt").write_text("safe fixture")
        self.real_git(["-C", str(self.origin), "add", "README.txt"])
        self.real_git(["-C", str(self.origin), "commit", "-qm", "initial"])
        self.real_git(["-C", str(self.origin), "tag", "-a", "v1.0.0", "-m", "test tag"])
        self.sha = self.real_git(["-C", str(self.origin), "rev-parse", "HEAD"]).strip()

    def real_git(self, args, timeout=120):
        # Replace the fixture remote only inside tests. Production disables file transport.
        args = [self.origin.as_uri() if arg == ROW["remote"] else arg for arg in args]
        return subprocess.run(["git", *args], check=True, text=True, capture_output=True,
                              timeout=timeout).stdout

    def resolution(self, tag="v1.0.0", commit=None):
        return {"tag": tag, "commit": commit or self.sha, "selection": "upstream-latest-release"}

    def test_archive_git_tag_and_verify_integrity(self):
        with patch.object(sg, "git", side_effect=self.real_git):
            entry = sg.download_source(self.home, ROW, self.resolution(), {"history":[]})
        path = self.home / entry["archive"]
        with tarfile.open(path) as archive:
            self.assertEqual(archive.extractfile("README.txt").read(), b"safe fixture")
        data = sg.manifest(self.home)
        sg.record(data, ROW, entry)
        sg.atomic_json(self.home / "manifest.json", data)
        self.assertEqual(sg.verify(self.home), 0)
        path.write_bytes(b"corrupted")
        self.assertEqual(sg.verify(self.home), 1)
        with self.assertRaises(sg.AcquisitionError):
            sg.download_source(self.home, ROW, self.resolution(), sg.get_state(data, ROW))

    def test_moved_tag_refused(self):
        with patch.object(sg, "git", side_effect=self.real_git):
            with self.assertRaisesRegex(sg.AcquisitionError, "Tag moved"):
                sg.download_source(self.home, ROW, self.resolution(commit=B), {"history":[]})
        self.assertFalse(sg.archive_path(self.home, "sample", B).exists())

    def test_two_versions_preserved_and_rollback(self):
        data = sg.manifest(self.home)
        with patch.object(sg, "git", side_effect=self.real_git):
            first = sg.download_source(self.home, ROW, self.resolution(), {"history":[]})
            sg.record(data, ROW, first)
            (self.origin / "README.txt").write_text("version two")
            self.real_git(["-C", str(self.origin), "commit", "-qam", "second"])
            self.real_git(["-C", str(self.origin), "tag", "v2.0.0"])
            second_sha = self.real_git(["-C", str(self.origin), "rev-parse", "HEAD"]).strip()
            second = sg.download_source(self.home, ROW, self.resolution("v2.0.0", second_sha),
                                        sg.get_state(data, ROW))
            sg.record(data, ROW, second)
        sg.atomic_json(self.home / "manifest.json", data)
        sg.rollback_source(self.home, "sample", self.sha)
        state = sg.manifest(self.home)["sources"]["sample"]
        self.assertEqual(len(state["history"]), 2)
        self.assertEqual(state["current"], first["commit"])
        self.assertTrue((self.home / second["archive"]).is_file())

    def test_writer_lock(self):
        with sg.writer_lock(self.home):
            with self.assertRaises(sg.AcquisitionError):
                with sg.writer_lock(self.home):
                    pass
        self.assertFalse((self.home / ".writer.lock").exists())


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.binary = b"synthetic test binary, not executable code"
        self.compressed = bz2.compress(self.binary)
        self.name = "restic_1.2.3_linux_amd64.bz2"

    def fake_fetch(self, data, name, dest, max_bytes):
        values = {
            "SHA256SUMS": (hashlib.sha256(self.compressed).hexdigest() + "  " + self.name + "\n").encode(),
            "SHA256SUMS.asc": b"synthetic-signature",
            self.name: self.compressed,
        }
        dest.write_bytes(values[name])

    def test_stage_verified_binary_without_execution(self):
        with patch.object(sg.platform, "system", return_value="Linux"), \
             patch.object(sg.platform, "machine", return_value="x86_64"), \
             patch.object(sg, "latest_release", return_value={"tag_name":"v1.2.3"}), \
             patch.object(sg, "fetch_asset", side_effect=self.fake_fetch), \
             patch.object(sg, "verify_restic_signature") as verify:
            sg.install_restic(self.home)
            verify.assert_called_once()
            target = self.home / "installed/restic/1.2.3-linux-amd64"
            self.assertEqual((target / "restic").read_bytes(), self.binary)
            self.assertEqual(sg.read_json(target / "receipt.json")["binary_sha256"],
                             hashlib.sha256(self.binary).hexdigest())
            with self.assertRaises(sg.AcquisitionError):
                sg.install_restic(self.home)

    def test_asset_checksum_mismatch_refused(self):
        def corrupt(data, name, dest, max_bytes):
            self.fake_fetch(data, name, dest, max_bytes)
            if name == self.name:
                dest.write_bytes(b"not the expected data")
        with patch.object(sg.platform, "system", return_value="Linux"), \
             patch.object(sg.platform, "machine", return_value="x86_64"), \
             patch.object(sg, "latest_release", return_value={"tag_name":"v1.2.3"}), \
             patch.object(sg, "fetch_asset", side_effect=corrupt), \
             patch.object(sg, "verify_restic_signature"):
            with self.assertRaisesRegex(sg.AcquisitionError, "checksum mismatch"):
                sg.install_restic(self.home)
        self.assertFalse((self.home / "installed/restic/1.2.3-linux-amd64").exists())

    @patch.object(sg.subprocess, "run")
    def test_wrong_signing_fingerprint_refused(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stdout="[GNUPG:] VALIDSIG " + A + " 2026", stderr="")
        with self.assertRaises(sg.AcquisitionError):
            sg.verify_restic_signature(Path("checksums"), Path("signature"))

    def test_wrong_asset_origin_refused(self):
        data = {"tag_name":"v1.2.3", "assets":[{"name":self.name,"browser_download_url":"https://evil.test/file"}]}
        with self.assertRaises(sg.AcquisitionError):
            sg.get_asset(data, self.name)


if __name__ == "__main__":
    unittest.main()
