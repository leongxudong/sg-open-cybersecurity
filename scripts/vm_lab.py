#!/usr/bin/env python3
"""Disposable, local-only DefectDojo lifecycle and Greenbone lab orchestration."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "modules/vulnerability"
LOCK = json.loads((MODULE / "lock.json").read_text())
OID = "1.3.6.1.4.1.25623.1.0.900600"  # Anonymous FTP Login Reporting
PARSER = "OpenVAS Parser v2"
API = "http://127.0.0.1:18080/api/v2/"
MAX_REPORT = 32 * 1024 * 1024


class LabError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise LabError(message)


def run(argv, *, cwd=None, env=None, stdin=None, capture=True, timeout=120):
    # Never dump stdout/stderr from operations that might contain credentials.
    result = subprocess.run(argv, cwd=cwd, env=env, input=stdin, text=True,
                            capture_output=capture, timeout=timeout)
    require(result.returncode == 0, f"{argv[0]} operation failed (exit {result.returncode})")
    return result.stdout if capture else ""


def local_env():
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("DD_", "COMPOSE_", "DJANGO_VERSION", "NGINX_VERSION",
                                "DEFECT_DOJO_", "DOCKER_HOST", "DOCKER_CONTEXT"))}
    require(not os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT"),
            "Remote Docker contexts are unsupported")
    return env


def check_host():
    require(sys.platform.startswith("linux"), "Use a dedicated Linux VM or Linux CI runner")
    require(run(["docker", "context", "show"], env=local_env()).strip() == "default",
            "Use the local Docker default context")
    run(["docker", "info"], env=local_env())


def write_private(path, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(content)


def wait(check, seconds, label, interval=5):
    deadline = time.monotonic() + seconds
    while True:
        try:
            value = check()
            if value:
                print("PASS:", label, flush=True)
                return value
        except (LabError, OSError, ValueError, KeyError):
            pass
        if time.monotonic() >= deadline:
            raise LabError(f"Timed out waiting for {label}")
        time.sleep(interval)


def fixture_xml(present):
    """Original synthetic OpenVAS-shaped report; not scanner output."""
    outer = ET.Element("report")
    report = ET.SubElement(outer, "report")
    rows = ET.SubElement(report, "results")
    # Keep a persistent, harmless control result to avoid relying on an empty import.
    for oid, name, severity, threat in [
        ("1.3.6.1.4.1.25623.1.0.999999999", "Synthetic service observation", "0.0", "Log"),
        *([(OID, "Anonymous FTP Login Reporting", "5.0", "Medium")] if present else [])
    ]:
        result = ET.SubElement(rows, "result")
        for key, value in [("name", name), ("host", "192.0.2.40"), ("port", "21/tcp"),
                           ("severity", severity), ("threat", threat),
                           ("description", "Synthetic parser fixture, not a live vulnerability")]:
            ET.SubElement(result, key).text = value
        nvt = ET.SubElement(result, "nvt", oid=oid)
        ET.SubElement(nvt, "name").text = name
        ET.SubElement(nvt, "tags").text = "summary=Lab fixture|solution=Disable anonymous access"
        ET.SubElement(ET.SubElement(result, "qod"), "value").text = "99"
    return ET.tostring(outer, encoding="utf-8", xml_declaration=True)


def xml_results(payload):
    require(len(payload) <= MAX_REPORT and b"<!DOCTYPE" not in payload.upper()
            and b"<!ENTITY" not in payload.upper(), "Unsafe or oversized XML report")
    root = ET.fromstring(payload)
    require(root.tag == "report", "Expected a report wrapper")
    report = root.find("report")
    require(report is not None and report.find("results") is not None,
            "Expected a complete OpenVAS report with a results element")
    return report, list(report.findall("results/result"))


def matching_results(payload, oid=OID):
    _, rows = xml_results(payload)
    return [row for row in rows if row.find("nvt") is not None
            and row.find("nvt").get("oid") == oid]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# Ignore proxy environment and never follow redirects with the API token.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def multipart(fields, report):
    boundary = "sgcyber-" + secrets.token_hex(16)
    chunks = []
    for key, value in fields.items():
        chunks.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode())
    chunks += [f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="report.xml"\r\nContent-Type: application/xml\r\n\r\n'.encode(),
               report, f"\r\n--{boundary}--\r\n".encode()]
    return b"".join(chunks), "multipart/form-data; boundary=" + boundary


class Dojo:
    def __init__(self, home):
        self.home = home.resolve()
        self.source = self.home / "defectdojo"
        self.envfile = self.home / "dojo.env"
        self.project = "sgcyber-vm-" + hashlib.sha256(str(self.home).encode()).hexdigest()[:10]
        self.token = None

    def compose(self, *args, timeout=120, capture=True):
        return run(["docker", "compose", "--project-name", self.project,
                    "--env-file", str(self.envfile), "-f", str(self.source / "docker-compose.yml"),
                    "-f", str(MODULE / "dojo.override.yml"), *args],
                   cwd=self.source, env=local_env(), capture=capture, timeout=timeout)

    def prepare(self):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not self.envfile.exists() and not self.source.exists(),
                "Existing lab state: use up/down, or choose a new home")
        ref = LOCK["defectdojo"]
        run(["git", "clone", "--depth", "1", "--branch", ref["tag"], "--",
             ref["repository"], str(self.source)], timeout=300)
        self.check_source()
        pw = secrets.token_hex(24)
        db = secrets.token_hex(24)
        values = {"DJANGO_VERSION": ref["tag"], "NGINX_VERSION": ref["tag"],
                  "DD_IMAGE_REGISTRY": "docker.io", "DD_ADMIN_PASSWORD": pw,
                  "DD_DATABASE_PASSWORD": db,
                  "DD_DATABASE_URL": f"postgresql://defectdojo:{db}@postgres:5432/defectdojo",
                  "DD_SECRET_KEY": secrets.token_hex(48), "DD_CREDENTIAL_AES_256_KEY": secrets.token_hex(16)}
        write_private(self.envfile, "".join(f"{k}={v}\n" for k, v in values.items()))
        self.check_ports()
        print("Prepared exact DefectDojo source and fresh local secrets.")

    def check_source(self):
        require(run(["git", "-C", str(self.source), "rev-parse", "HEAD"]).strip()
                == LOCK["defectdojo"]["commit"], "DefectDojo commit mismatch")
        require(not run(["git", "-C", str(self.source), "status", "--porcelain",
                         "--untracked-files=no"]).strip(), "Modified upstream source")

    def check_ports(self):
        self.check_source()
        cfg = json.loads(self.compose("config", "--format", "json"))
        for name, service in cfg["services"].items():
            ports = service.get("ports", [])
            if name == "nginx":
                require(len(ports) == 1 and ports[0].get("host_ip") == "127.0.0.1"
                        and str(ports[0].get("published")) == "18080"
                        and int(ports[0].get("target")) == 8080, "Unsafe UI port")
            else:
                require(not ports, f"Unexpected published port on {name}")
            require(not service.get("privileged") and service.get("network_mode") != "host",
                    "Unsafe container network or privilege")
            expected_networks = {"default", "edge"} if name == "nginx" else {"default"}
            require(set(service.get("networks", {})) == expected_networks,
                    f"Unexpected networks on {name}")
        require(cfg["networks"]["default"].get("internal") is True, "Backend network must be internal")
        require(cfg["networks"]["edge"].get("driver") == "bridge", "Edge must be a dedicated bridge")

    def password(self):
        return dict(line.split("=", 1) for line in self.envfile.read_text().splitlines())["DD_ADMIN_PASSWORD"]

    def request(self, endpoint, *, data=None, report=None, auth=True):
        headers = {}
        if auth:
            require(bool(self.token), "API token not established")
            headers["Authorization"] = "Token " + self.token
        payload = None
        if report is not None:
            payload, headers["Content-Type"] = multipart(data, report)
        elif data is not None:
            payload = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(API + endpoint, data=payload, headers=headers)
        try:
            with OPENER.open(req, timeout=120) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as exc:
            raise LabError(f"DefectDojo {endpoint.split('?')[0]} HTTP {exc.code}") from None

    def connect(self):
        last_error = None

        def login():
            nonlocal last_error
            try:
                response = self.request("api-token-auth/", data={"username": "admin", "password": self.password()}, auth=False)
                return response.get("token")
            except (LabError, OSError) as exc:
                message = str(exc) if isinstance(exc, LabError) else type(exc).__name__
                if message != last_error:
                    print("API readiness diagnostic:", message, flush=True)
                    last_error = message
                return None

        try:
            self.token = wait(login, 600, "DefectDojo authenticated REST API")
        except LabError:
            # Service names and status only, no environment or application logs.
            try:
                print(self.compose("ps", "-a"), flush=True)
            except LabError:
                pass
            raise

    def up(self):
        self.check_ports()
        self.compose("pull", timeout=900, capture=False)
        self.compose("up", "-d", "--no-build", timeout=900, capture=False)
        self.connect()

    def down(self):
        self.check_ports()
        self.compose("down", timeout=180, capture=False)

    def findings(self, test):
        response = self.request(f"findings/?test={test}&limit=1000")
        require(not response.get("next"), "Unexpected paginated finding set")
        return response.get("results", [])

    def begin(self, before):
        require(bool(matching_results(before)), "Expected named VT in baseline")
        if not self.token:
            self.connect()
        key = "sgcyber-" + secrets.token_hex(5)
        common = {"scan_type": PARSER, "minimum_severity": "Info",
                  "active": "true", "verified": "false", "close_old_findings": "false"}
        result = self.request("import-scan/", data={**common, "auto_create_context": "true",
            "product_type_name": "SG Cyber Lab", "product_name": key,
            "engagement_name": key, "test_title": key}, report=before)
        test = result.get("test")
        require(type(test) is int, "Import did not return a test ID")
        findings = self.findings(test)
        target = [f for f in findings if f.get("vuln_id_from_tool") == OID and f.get("active") is True]
        require(len(target) == 1, "Expected one active imported anonymous FTP finding")
        fid = target[0]["id"]
        self.request("reimport-scan/", data={**common, "test": str(test)}, report=before)
        retained = [f for f in self.findings(test) if f.get("vuln_id_from_tool") == OID]
        require(len(retained) == 1 and retained[0]["id"] == fid and retained[0]["active"],
                "Baseline reimport did not retain exact finding")
        print("PASS: baseline imported and repeated import retained exact active finding", flush=True)
        return test, fid

    def finish(self, test, fid, before, after, evidence, *, mode):
        require(matching_results(before) and not matching_results(after),
                "Expected named VT present before and absent after")
        # Closing old findings is safe only for a complete comparable scan of this dedicated test.
        common = {"scan_type": PARSER, "minimum_severity": "Info",
                  "active": "true", "verified": "false", "close_old_findings": "true"}
        self.request("reimport-scan/", data={**common, "test": str(test)}, report=after)
        closed = self.request(f"findings/{fid}/")
        require(closed.get("active") is False and bool(closed.get("is_mitigated")),
                "Exact finding was not closed/mitigated on reimport")
        result = {"mode": mode, "synthetic": True, "defectdojo": LOCK["defectdojo"],
                  "parser": PARSER, "test_id": test, "finding_id": fid, "nvt_oid": OID,
                  "baseline_sha256": hashlib.sha256(before).hexdigest(),
                  "retest_sha256": hashlib.sha256(after).hexdigest(),
                  "checks": {"import_active": True, "repeat_same_finding": True,
                             "retest_closed_exact_finding": True},
                  "scope": "Disposable synthetic target or fixture only; not production or certification evidence"}
        evidence.parent.mkdir(parents=True, exist_ok=True)
        evidence.write_text(json.dumps(result, indent=2) + "\n")
        print("PASS: exact finding imported, deduplicated and closed by reimport", flush=True)

    def lifecycle(self, before, after, evidence, *, mode):
        require(not matching_results(after), "Expected named VT absent after")
        test, fid = self.begin(before)
        self.finish(test, fid, before, after, evidence, mode=mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", type=Path, default=ROOT / ".sgcyber/vm-lab")
    parser.add_argument("--evidence", type=Path, default=ROOT / ".sgcyber/vm-dojo-evidence.json")
    parser.add_argument("command", choices=["dojo-prepare", "dojo-up", "dojo-demo", "dojo-down"])
    args = parser.parse_args()
    try:
        check_host()
        dojo = Dojo(args.home)
        if args.command == "dojo-demo":
            dojo.lifecycle(fixture_xml(True), fixture_xml(False), args.evidence,
                           mode="synthetic-openvas-parser-fixture")
        else:
            getattr(dojo, args.command.split("-")[1])()
        return 0
    except (LabError, OSError, ValueError, ET.ParseError, subprocess.SubprocessError) as exc:
        print("ERROR:", exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
