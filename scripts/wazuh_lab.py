#!/usr/bin/env python3
"""Reproducible, localhost-only Wazuh lab and end-to-end synthetic event test."""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "modules" / "wazuh"
LOCK = json.loads((MODULE / "lock.json").read_text())
VERSION = LOCK["version"]
AGENT = "sgcyber-demo"
SERVICES = ("wazuh.manager", "wazuh.indexer", "wazuh.dashboard")
LOG = "/var/log/sgcyber-lab.log"
IP = "192.0.2.37"  # documentation-only address


class LabError(RuntimeError):
    pass


def run(args, cwd=None, input_text=None, env=None, timeout=120, quiet=False):
    """Never use a shell; do not print captured credentials, tokens or raw API responses."""
    try:
        result = subprocess.run(args, cwd=cwd, input=input_text, text=True, env=env,
                                capture_output=quiet, check=True, timeout=timeout)
    except subprocess.CalledProcessError as exc:
        curl_status = re.search(r"curl: \(\d+\) The requested URL returned error: (\d+)", exc.stderr or "")
        suffix = f"; HTTP {curl_status.group(1)}" if curl_status else ""
        raise LabError(f"{args[0]} operation failed (exit {exc.returncode}){suffix}; review lab status privately") from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LabError(f"{args[0]} operation could not complete") from exc
    return result.stdout.strip() if quiet else ""


def require(condition, message):
    if not condition:
        raise LabError(message)


def private_env():
    env = dict(os.environ)
    for key in list(env):
        if key.startswith(("WAZUH_", "COMPOSE_", "SGCYBER_")):
            del env[key]
    return env


def check_host():
    require(sys.platform.startswith("linux"), "Use a dedicated Linux VM or Linux GitHub-hosted runner.")
    require(not os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT"),
            "Remote/custom Docker contexts are unsupported.")
    require(run(["docker", "context", "show"], quiet=True) == "default",
            "Use the local Docker default context.")
    run(["docker", "info"], quiet=True)
    version = run(["docker", "compose", "version", "--short"], quiet=True)
    numbers = re.search(r"(\d+)\.(\d+)\.(\d+)", version)
    require(numbers and tuple(map(int, numbers.groups())) >= (2, 24, 4),
            "Docker Compose >= 2.24.4 required.")
    value = int(Path("/proc/sys/vm/max_map_count").read_text())
    require(value >= 262144, "Set vm.max_map_count >= 262144 before starting Wazuh.")
    if os.geteuid() != 0:
        require(shutil.which("sudo"), "sudo is required for upstream certificate ownership setup.")


def clone_pinned(url, expected, target):
    if not target.exists():
        if target.parent.exists() and not target.parent.is_dir():
            raise LabError("Invalid local path")
        run(["git", "clone", "--depth", "1", "--branch", LOCK["tag"], "--", url, str(target)],
            timeout=300)
    actual = run(["git", "-C", str(target), "rev-parse", "HEAD"], quiet=True)
    require(actual == expected, "Upstream commit does not match reviewed lock; refusing to execute.")
    dirty = run(["git", "-C", str(target), "status", "--porcelain", "--untracked-files=no"], quiet=True)
    require(not dirty, "Tracked upstream files were modified; use a fresh lab directory.")


class Lab:
    def __init__(self, home):
        self.home = home.resolve()
        self.upstream = self.home / "wazuh-docker"
        self.assistant = self.home / "wazuh-installation-assistant"
        self.stack = self.upstream / "single-node"
        self.project = "sgcyber-wazuh-" + hashlib.sha256(str(self.home).encode()).hexdigest()[:10]
        self.receipt = self.home / "prepared.json"

    def compose_args(self, *args):
        return ["docker", "compose", "--project-name", self.project,
                "--file", str(self.stack / "docker-compose.yml"),
                "--file", str(self.stack / "compose.lab.yml"), *args]

    def compose(self, *args, quiet=False, input_text=None, timeout=120, env=None):
        return run(self.compose_args(*args), cwd=self.stack, quiet=quiet,
                   input_text=input_text, timeout=timeout, env=env or private_env())

    def exec(self, service, *args, input_text=None, timeout=30):
        return self.compose("exec", "-T", service, *args, input_text=input_text, timeout=timeout, quiet=True)

    def prepare(self):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not self.receipt.exists(), "Lab is already prepared; use up/status/down. Never regenerate credentials.")
        clone_pinned(LOCK["docker_repository"], LOCK["docker_commit"], self.upstream)
        clone_pinned(LOCK["assistant_repository"], LOCK["assistant_commit"], self.assistant)
        # Refuse partially prepared state rather than silently rotating secrets.
        for p in ("config/credentials", "wazuh-ca", "wazuh-certificates"):
            require(not (self.stack / p).exists(), "Partial preparation found; inspect or use a new lab home.")
        shutil.copyfile(MODULE / "config.yml", self.stack / "config.yml")
        shutil.copyfile(MODULE / "compose.lab.yml", self.stack / "compose.lab.yml")
        (self.stack / "sgcyber-events.log").touch(mode=0o644, exist_ok=False)
        # Build the upstream certificate tool from reviewed commit, not a mutable downloaded script.
        run(["bash", str(self.assistant / "builder.sh"), "--cert-tool"], cwd=self.assistant, timeout=120)
        shutil.copyfile(self.assistant / "wazuh-certs-tool.sh", self.stack / "wazuh-certs-tool.sh")
        cert_script = str(self.upstream / "tools/utils/deployment/certificates-conf.sh")
        prefix = [] if os.geteuid() == 0 else ["sudo"]
        run([*prefix, "bash", cert_script, "--cert", "--copy", "--priv"], cwd=self.stack, timeout=240)
        # No credentials supplied through environment; let the pinned upstream tool generate them.
        credential_script = str(self.upstream / "tools/utils/deployment/credentials-conf.sh")
        run([*prefix, "bash", credential_script], cwd=self.stack, env=private_env(), timeout=120)
        self.receipt.write_text(json.dumps({"version": VERSION, "upstream": LOCK, "project": self.project},
                                           indent=2) + "\n")
        self.receipt.chmod(0o600)
        self.validate_ports()
        print("Prepared pinned Wazuh stack with fresh credentials and certificates.")

    def prepared(self):
        require(self.receipt.is_file(), "Run prepare first.")
        require(json.loads(self.receipt.read_text())["upstream"] == LOCK,
                "Lab was prepared against a different version; use a new lab home.")
        clone_pinned(LOCK["docker_repository"], LOCK["docker_commit"], self.upstream)
        require((self.stack / "compose.lab.yml").read_bytes() == (MODULE / "compose.lab.yml").read_bytes(),
                "Lab override changed since preparation; inspect before continuing.")

    def validate_ports(self):
        cfg = json.loads(self.compose("--profile", "demo", "config", "--format", "json", quiet=True))
        for name, service in cfg["services"].items():
            ports = service.get("ports", [])
            if name == "wazuh.dashboard":
                require(len(ports) == 1 and ports[0].get("host_ip") == "127.0.0.1"
                        and str(ports[0].get("published")) == "8443"
                        and int(ports[0].get("target")) == 443, "Unsafe dashboard port mapping")
            else:
                require(not ports, f"Unsafe published port(s) on {name}")
            require(not service.get("privileged") and service.get("network_mode") != "host",
                    "Privileged/host-network service is not allowed")
            require(service["image"] == f"wazuh/{name.replace('.', '-')}:{VERSION}",
                    f"Unexpected image for {name}")

    def up(self):
        self.prepared()
        self.validate_ports()
        self.compose("up", "-d", "--wait", "--wait-timeout", "600", timeout=1100)
        self.health()
        print("Central services healthy. Dashboard: https://127.0.0.1:8443")

    def health(self):
        for name in SERVICES:
            cid = self.compose("ps", "-q", name, quiet=True)
            require(bool(cid), f"Missing container: {name}")
            state = run(["docker", "inspect", "--format", "{{.State.Health.Status}}", cid], quiet=True)
            require(state == "healthy", f"{name} is not healthy")
        return True

    def credentials(self, component, key):
        p = self.stack / "config/credentials" / (component + ".env")
        for line in p.read_text().splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1]
        raise LabError("Credential file is missing the requested key")

    @staticmethod
    def curl_config(user=None, token=None, data=None, method="GET"):
        # JSON string escaping matches curl --config quoted-string escaping for this safe data.
        options = [f"request = {json.dumps(method)}"]
        if user:
            options.append("user = " + json.dumps(user))
        if token:
            options.append("header = " + json.dumps("Authorization: Bearer " + token))
        if data is not None:
            options += ['header = "Content-Type: application/json"', "data = " + json.dumps(json.dumps(data))]
        return "\n".join(options) + "\n"

    def manager_request(self, path, method="GET", token=None):
        user = None if token else "wazuh:" + self.credentials("manager", "WAZUH_MANAGER_API_PASSWORD")
        config = self.curl_config(user=user, token=token, method=method)
        return self.exec("wazuh.manager", "curl", "-fsS", "--max-time", "20",
                         "--cacert", "/etc/wazuh-manager/ca/root-ca.pem", "-K", "-",
                         "https://wazuh.manager:55000" + path, input_text=config)

    def manager_token(self):
        token = self.manager_request("/security/user/authenticate?raw=true", "POST")
        require(bool(re.fullmatch(r"[A-Za-z0-9._~+/=-]{40,}", token)), "Unexpected manager token response")
        return token

    def agent_active(self, token):
        data = json.loads(self.manager_request("/agents?select=name,status", token=token))
        return any(x.get("name") == AGENT and x.get("status") == "active"
                   for x in data.get("data", {}).get("affected_items", []))

    def index_request(self, path, query=None):
        password = self.credentials("indexer", "WAZUH_INDEXER_ADMIN_PASSWORD")
        config = self.curl_config(user="admin:" + password, data=query,
                                  method="POST" if query is not None else "GET")
        response = self.exec("wazuh.indexer", "curl", "-fsS", "--max-time", "20",
                             "--cacert", "/usr/share/wazuh-indexer/config/certs/root-ca.pem",
                             "-K", "-", "https://wazuh.indexer:9200/" + path,
                             input_text=config)
        return json.loads(response)

    def index_search(self, index, query):
        result = self.index_request(index + "/_search?ignore_unavailable=true&allow_no_indices=true", query)
        require(not result.get("timed_out") and not result.get("_shards", {}).get("failed", 0),
                "Indexer reported search timeout or failed shard")
        return result.get("hits", {}).get("hits", [])

    def diagnose_event(self, marker):
        # Diagnostics print only a source-presence flag and stream names, not logs.
        try:
            flag = self.exec("wazuh.manager", "sh", "-c",
                 'if grep -R -qF -- "$1" /var/wazuh-manager/logs/standard-wazuh-events-v5 2>/dev/null; then echo yes; else echo no; fi',
                 "sgcyber", marker)
            print("Unique marker found in manager normalization logs:", flag, flush=True)
        except LabError as exc:
            print("Could not inspect manager normalization logs:", exc, flush=True)
        try:
            data = self.index_request("_data_stream/wazuh-events-v5-*")
            print("Event streams:", [x.get("name") for x in data.get("data_streams", [])], flush=True)
        except LabError as exc:
            print("Could not list event streams:", exc, flush=True)

    def ensure_agent(self):
        # Always use the isolated internal Compose network and single-use token.
        cid = self.compose("--profile", "demo", "ps", "-q", "wazuh.agent", quiet=True)
        if not cid:
            token = self.exec("wazuh.manager", "/var/wazuh-manager/bin/wazuh-manager-authd",
                              "--create-enrollment-token", "--address", "wazuh.manager",
                              "--max-uses", "1", "--ttl", "1h").splitlines()[0].strip()
            require(bool(re.fullmatch(r"[A-Za-z0-9._~+/=-]{40,}", token)), "Invalid enrollment token")
            env = private_env()
            env["SGCYBER_ENROLLMENT_TOKEN"] = token
            self.compose("--profile", "demo", "up", "-d", "--no-deps", "--wait",
                         "--wait-timeout", "180", "wazuh.agent", timeout=600, env=env)
        self.exec("wazuh.agent", "sh", "-c",
                  "grep -q '/var/log/sgcyber-lab.log' /var/ossec/etc/ossec.conf || "
                  "sed -i '0,/<\\/ossec_config>/s#</ossec_config>#<localfile><location>/var/log/sgcyber-lab.log</location><log_format>syslog</log_format></localfile></ossec_config>#' /var/ossec/etc/ossec.conf")
        self.exec("wazuh.agent", "/var/ossec/bin/wazuh-logcollector", "-t")
        self.compose("--profile", "demo", "restart", "wazuh.agent", timeout=90)

    def demo(self, evidence):
        self.prepared()
        self.validate_ports()
        self.health()
        cluster = self.index_request("_cluster/health")
        require(cluster.get("status") in {"green", "yellow"}, "Indexer cluster health not ready")
        print("PASS: authenticated TLS indexer API", flush=True)
        self.ensure_agent()
        token = self.manager_token()
        wait_for(lambda: self.agent_active(token), 180, "agent active")
        # Do not depend on optional debug messages in the agent logs. Verify the
        # persistent configuration, readability of the mounted file and daemon status.
        self.exec("wazuh.agent", "sh", "-c",
                  "grep -qF '/var/log/sgcyber-lab.log' /var/ossec/etc/ossec.conf && "
                  "test -r /var/log/sgcyber-lab.log")
        wait_for(lambda: "wazuh-logcollector is running" in
                 self.exec("wazuh.agent", "/var/ossec/bin/wazuh-control", "status").lower(),
                 90, "log collector daemon running")
        time.sleep(5)
        marker = "sgcyberlab" + secrets.token_hex(6)
        now = dt.datetime.now(dt.timezone.utc)
        def emit(attempt):
            timestamp = dt.datetime.now(dt.timezone.utc)
            stamp = timestamp.strftime("%b ") + f"{timestamp.day:2}" + timestamp.strftime(" %H:%M:%S")
            line = f"{stamp} sgcyber-demo sshd[2201]: Failed password for invalid user {marker} from {IP} port {50688 + attempt} ssh2"
            with (self.stack / "sgcyber-events.log").open("a") as stream:
                stream.write(line + "\n")
            self.exec("wazuh.agent", "grep", "-qF", marker, LOG)
            print("PASS: synthetic test line visible inside agent container", flush=True)

        emit(0)
        print("Waiting for indexing and detection.", flush=True)
        next_retry = time.monotonic() + 30
        attempt = 0
        last_error = None

        def find_event():
            nonlocal next_retry, attempt, last_error
            if attempt < 3 and time.monotonic() >= next_retry:
                attempt += 1
                emit(attempt)
                next_retry = time.monotonic() + 30
            # Search actual normalized documents rather than guessing a decoder field.
            try:
                hits = self.index_search("wazuh-events-v5-*",
                    {"size": 500, "query": {"match_all": {}}, "sort": [{"@timestamp": {"order":"desc", "unmapped_type":"date"}}]})
                return find_marker(hits, marker, required=IP)
            except (LabError, ValueError) as exc:
                if str(exc) != last_error:
                    print("Indexer search diagnostic:", exc, flush=True)
                    last_error = str(exc)
                return None

        def find_finding():
            hits = self.index_search("wazuh-findings-v5-*",
                  {"size": 500, "query": {"match_all": {}}, "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]})
            return find_marker(hits, marker)

        try:
            event = wait_for(find_event, 240, "unique normalized authentication event")
            finding = wait_for(find_finding, 300, "unique security finding")
        except LabError:
            self.diagnose_event(marker)
            raise
        result = {
            "module": "wazuh", "version": VERSION, "docker_commit": LOCK["docker_commit"],
            "time_utc": now.isoformat(), "synthetic": True, "agent": AGENT,
            "checks": {"central_services_healthy": True, "agent_active": True,
                       "unique_event_found": True, "unique_finding_found": True},
            "synthetic_username": marker, "synthetic_ip": IP,
            "event_index": event["_index"], "event_id": event["_id"],
            "finding_index": finding["_index"], "finding_id": finding["_id"],
            "limits": "Synthetic Docker lab, not production coverage or certification evidence."
        }
        evidence.parent.mkdir(parents=True, exist_ok=True)
        evidence.write_text(json.dumps(result, indent=2) + "\n")
        print("PASS: enrolled agent, indexed synthetic event and corresponding security finding.")
        print("Sanitized evidence:", evidence)

    def down(self):
        self.prepared()
        self.compose("--profile", "demo", "down", timeout=180)
        print("Stopped lab; named volumes retained. No volume deletion.")


def find_marker(hits, marker, required=None):
    for hit in hits:
        content = json.dumps(hit.get("_source", {}), sort_keys=True)
        if marker in content and (required is None or required in content):
            return hit
    return None


def wait_for(check, seconds, label, interval=5):
    deadline = time.monotonic() + seconds
    while True:
        try:
            result = check()
            if result:
                print("PASS:", label, flush=True)
                return result
        except (LabError, ValueError, KeyError):
            pass
        if time.monotonic() >= deadline:
            raise LabError(f"Timed out waiting for {label}")
        time.sleep(interval)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--home", type=Path, default=ROOT / ".sgcyber/wazuh-lab")
    p.add_argument("command", choices=["prepare", "up", "demo", "status", "down"])
    p.add_argument("--evidence", type=Path, default=ROOT / ".sgcyber/wazuh-evidence.json")
    args = p.parse_args()
    try:
        check_host()
        lab = Lab(args.home)
        if args.command == "demo":
            lab.demo(args.evidence)
        elif args.command == "status":
            lab.prepared()
            lab.compose("--profile", "demo", "ps")
        else:
            getattr(lab, args.command)()
        return 0
    except (LabError, OSError, KeyError, ValueError) as exc:
        print("ERROR:", exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
