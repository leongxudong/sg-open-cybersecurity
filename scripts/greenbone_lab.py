#!/usr/bin/env python3
"""Run the real Greenbone scanner against a single disposable internal FTP target."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

from vm_lab import (ROOT, MODULE, LOCK, OID, Dojo, LabError, check_host,
                    local_env, matching_results, require, run, wait, write_private, xml_results)

PORT = "2121/tcp"
SERVICES = ("gvmd", "ospd-openvas", "openvasd", "gvm-tools", "ftp-target")


def command(tag, attrs=None, **fields):
    root = ET.Element(tag, attrs or {})
    for key, value in fields.items():
        ET.SubElement(root, key).text = str(value)
    return root


def report_payload(reply, report_id, address):
    outer = reply.find("report")
    require(outer is not None and outer.get("id") == report_id, "Wrong report ID")
    payload = ET.tostring(outer, encoding="utf-8", xml_declaration=True)
    inner, rows = xml_results(payload)
    require(bool(inner.findtext("scan_start")) and bool(inner.findtext("scan_end")),
            "Missing scan completion timestamps")
    hosts = {r.findtext("host", "").strip() for r in rows}
    require(hosts == {address}, "Report must contain only the isolated target")
    require(any(r.findtext("port") == PORT for r in rows),
            "Report does not demonstrate the target FTP port was assessed")
    return payload


class Greenbone:
    def __init__(self, home):
        self.home = home.resolve()
        self.source = self.home / "greenbone-docs"
        self.state = self.home / "ftp-state"
        self.pwfile = self.home / "greenbone-password"
        self.compose_path = self.source / LOCK["greenbone"]["compose_path"]
        self.project = Dojo(home).project + "-gvm"

    def env(self):
        return dict(local_env(), SGCYBER_VM_MODULE=str(MODULE), SGCYBER_VM_STATE=str(self.state))

    def compose(self, *args, timeout=120, stdin=None, capture=True):
        return run(["docker", "compose", "--project-name", self.project,
                    "-f", str(self.compose_path), "-f", str(MODULE / "greenbone.override.yml"),
                    *args], cwd=self.home, env=self.env(), stdin=stdin,
                   timeout=timeout, capture=capture)

    def prepare(self):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not any(p.exists() for p in (self.source, self.state, self.pwfile)),
                "Existing Greenbone lab state; use a new home")
        # Official feed images are large; do not quietly consume a small workstation.
        require(shutil.disk_usage(self.home).free >= 25 * 1024**3, "At least 25 GiB free required for Greenbone")
        ref = LOCK["greenbone"]
        run(["git", "init", str(self.source)])
        run(["git", "-C", str(self.source), "remote", "add", "origin", ref["repository"]])
        run(["git", "-C", str(self.source), "fetch", "--depth", "1", "origin", ref["commit"]], timeout=300)
        run(["git", "-C", str(self.source), "checkout", "--detach", "FETCH_HEAD"])
        self.state.mkdir(mode=0o755)
        (self.state / "allow-anonymous").touch()
        write_private(self.pwfile, secrets.token_hex(24))
        self.check_config()

    def check_config(self):
        require(run(["git", "-C", str(self.source), "rev-parse", "HEAD"]).strip()
                == LOCK["greenbone"]["commit"], "Greenbone compose commit mismatch")
        require(not run(["git", "-C", str(self.source), "status", "--porcelain",
                         "--untracked-files=no"]).strip(), "Modified upstream source")
        cfg = json.loads(self.compose("config", "--format", "json"))
        require(cfg["networks"]["default"].get("internal") is True, "Scanner network must be internal")
        for name, service in cfg["services"].items():
            require(not service.get("ports"), f"Unexpected published port: {name}")
            require(not service.get("privileged") and service.get("network_mode") != "host",
                    f"Unsafe container privilege/network: {name}")
            require(set(service.get("networks", {})) == {"default"}, "Unexpected network")
        target = cfg["services"]["ftp-target"]
        require(target.get("read_only") and "ALL" in target.get("cap_drop", []), "Unsafe target")

    def up(self):
        self.check_config()
        self.compose("pull", "--include-deps", "--ignore-buildable", *SERVICES, timeout=1800, capture=False)
        self.compose("build", "ftp-target", timeout=300, capture=False)
        self.compose("up", "-d", "--no-build", *SERVICES, timeout=1800, capture=False)
        # The official upstream initialization command uses the gvmd account.
        # Password is never printed; only isolated hosts are supported.
        def rotate():
            self.compose("exec", "-T", "-u", "gvmd", "gvmd", "gvmd", "--user=admin",
                         "--new-password=" + self.pwfile.read_text(), timeout=60)
            return True
        wait(rotate, 900, "Greenbone administrator password set", 20)
        wait(lambda: self.gmp(command("get_version")), 900, "authenticated GMP API", 15)

    def gmp(self, xml):
        req = json.dumps({"password": self.pwfile.read_text(),
                          "command": ET.tostring(xml, encoding="unicode")})
        response = self.compose("exec", "-T", "gvm-tools", "python3", "-c",
                                (MODULE / "gmp_client.py").read_text(), stdin=req, timeout=120)
        return ET.fromstring(response)

    def target_address(self):
        cid = self.compose("ps", "-q", "ftp-target").strip()
        require(bool(cid), "Missing FTP target container")
        data = json.loads(run(["docker", "inspect", cid], env=local_env()))[0]
        networks = data["NetworkSettings"]["Networks"]
        require(len(networks) == 1, "Target must have exactly one network")
        name, network = next(iter(networks.items()))
        require(name == self.project + "_default", "Target outside lab network")
        info = json.loads(run(["docker", "network", "inspect", name], env=local_env()))[0]
        require(info["Internal"] is True, "Target network not internal")
        address = ipaddress.ip_address(network["IPAddress"])
        require(address.version == 4 and address.is_private and not address.is_loopback,
                "Target must be a private IPv4 container address")
        return str(address)

    def probe(self, anonymous):
        # Check local service behavior independently; not a replacement for scanner coverage.
        code = """import ftplib,sys
f=ftplib.FTP()
f.connect('127.0.0.1',2121,timeout=5)
try:
    f.login('anonymous','lab@example.invalid')
    ok=True
except ftplib.error_perm:
    ok=False
finally:
    f.close()
sys.exit(0 if ok == (sys.argv[1]=='yes') else 1)
"""
        self.compose("exec", "-T", "ftp-target", "python", "-c", code,
                     "yes" if anonymous else "no")
        return True

    def config_and_scanner(self):
        configs = self.gmp(command("get_configs", {"filter": "rows=-1"}))
        scanners = self.gmp(command("get_scanners", {"filter": "rows=-1"}))
        config = next((x.get("id") for x in configs.findall("config")
                       if x.findtext("name") == "Full and fast"), None)
        scanner = next((x.get("id") for x in scanners.findall("scanner")
                        if x.findtext("name") == "OpenVAS Default"), None)
        if not config or not scanner:
            return None
        nvt = self.gmp(command("get_info", {"type": "NVT", "info_id": OID}))
        return (config, scanner) if nvt.find(".//nvt") is not None or nvt.find(".//info") is not None else None

    def scan(self, task, address):
        reply = self.gmp(command("start_task", {"task_id": task}))
        report_id = reply.findtext("report_id")
        require(bool(report_id), "Scan start did not return report ID")
        deadline = time.monotonic() + 1800
        last = None
        while time.monotonic() < deadline:
            task_reply = self.gmp(command("get_tasks", {"task_id": task, "details": "1"}))
            state = task_reply.findtext("task/status")
            if state != last:
                print("Greenbone task status:", state, flush=True)
                last = state
            if state == "Done":
                response = self.gmp(command("get_reports", {"report_id": report_id, "details": "1",
                    "ignore_pagination": "1", "filter": "rows=-1 min_qod=0 levels=hmlg"}))
                return report_id, report_payload(response, report_id, address)
            require(state not in {"Stopped", "Interrupted", "Internal Error", "Delete Requested"},
                    "Scanner did not complete successfully")
            time.sleep(15)
        raise LabError("Scan exceeded timeout; no closure performed")

    def demo(self, evidence):
        self.check_config()
        require((self.state / "allow-anonymous").exists(), "Use a fresh lab for repeatable baseline")
        address = self.target_address()
        wait(lambda: self.probe(True), 60, "anonymous FTP login allowed on disposable target")
        config, scanner = wait(self.config_and_scanner, 1800, "feed scan config and default scanner available", 30)
        name = "sgcyber-" + secrets.token_hex(5)
        target = self.gmp(command("create_target", name=name, hosts=address,
                                  port_range="T:2121", alive_tests="Consider Alive")).get("id")
        require(bool(target), "Target creation failed")
        task_command = command("create_task", name=name)
        for tag, identifier in (("config", config), ("target", target), ("scanner", scanner)):
            ET.SubElement(task_command, tag, id=identifier)
        task = self.gmp(task_command).get("id")
        require(bool(task), "Task creation failed")
        baseline_id, baseline = self.scan(task, address)
        require(bool(matching_results(baseline)), "Live scan did not detect anonymous FTP; refusing fixture substitution")
        write_private(self.home / "before.xml", baseline.decode())
        dojo = Dojo(self.home)
        dojo.connect()
        test, fid = dojo.begin(baseline)
        # Remediate only the intentionally vulnerable synthetic service.
        (self.state / "allow-anonymous").unlink()
        self.compose("restart", "ftp-target")
        wait(lambda: self.probe(False), 60, "anonymous FTP login now denied, service still reachable")
        require(self.target_address() == address, "Target IP changed; reports not comparable")
        after_id, after = self.scan(task, address)
        require(after_id != baseline_id and not matching_results(after), "Retest not clean for the exact VT")
        # Save private raw reports locally. CI publishes only the evidence summary.
        write_private(self.home / "after.xml", after.decode())
        dojo.finish(test, fid, baseline, after, evidence, mode="live-greenbone-synthetic-target")
        result = json.loads(evidence.read_text())
        result.update({"greenbone": LOCK["greenbone"], "baseline_report_id": baseline_id,
                       "retest_report_id": after_id, "image_receipt": self.image_receipt(), "checks": {**result["checks"],
                       "live_baseline_detected": True, "anonymous_login_denied": True,
                       "same_target_and_ftp_port_retested": True, "live_retest_vt_absent": True}})
        evidence.write_text(json.dumps(result, indent=2) + "\n")
        print("PASS: live Greenbone scan to DefectDojo remediation verification")

    def image_receipt(self):
        ids = self.compose("ps", "-q").splitlines()
        result = {}
        for container in ids:
            info = json.loads(run(["docker", "inspect", container], env=local_env()))[0]
            name = info["Config"]["Labels"]["com.docker.compose.service"]
            image = json.loads(run(["docker", "image", "inspect", info["Image"]], env=local_env()))[0]
            result[name] = {"id": image["Id"], "repo_digests": image.get("RepoDigests", [])}
        return result

    def down(self):
        self.check_config()
        self.compose("down", timeout=300, capture=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--home", type=Path, default=ROOT / ".sgcyber/vm-lab")
    p.add_argument("--evidence", type=Path, default=ROOT / ".sgcyber/vm-live-evidence.json")
    p.add_argument("command", choices=["prepare", "up", "demo", "down"])
    args = p.parse_args()
    try:
        check_host()
        getattr(Greenbone(args.home), args.command)(*([args.evidence] if args.command == "demo" else []))
        return 0
    except (LabError, OSError, ValueError, ET.ParseError, subprocess.SubprocessError) as exc:
        print("ERROR:", exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
