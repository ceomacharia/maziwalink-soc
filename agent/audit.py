#!/usr/bin/env python3
"""MaziwaLink SOC vulnerability audit: inspects the target and reports findings to the SOC."""
import json, os, re, socket, subprocess, urllib.error, urllib.request

SOC_URL = os.environ.get("SOC_FINDINGS_URL", "http://192.168.56.1:8001/api/findings/")
API_KEY = os.environ["SOC_INGEST_KEY"]
APP_URL = os.environ.get("APP_URL", "http://192.168.56.102")
EXPECTED_PORTS = {22, 80, 443}
HOST = socket.gethostname()
findings = []


def add(check_id, title, severity, evidence, mitigation):
    findings.append({"check_id": check_id, "title": title, "severity": severity,
                     "evidence": evidence, "mitigation": mitigation})


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def check_ssh():
    cfg = {}
    for line in run(["sshd", "-T"]).splitlines():
        key, _, value = line.partition(" ")
        cfg[key] = value
    if cfg.get("passwordauthentication") == "yes":
        add("ssh_password_auth", "SSH allows password logins", "MEDIUM", "passwordauthentication yes",
            "Use key-based authentication and set PasswordAuthentication no in sshd_config.")
    if cfg.get("permitrootlogin") == "yes":
        add("ssh_root_login", "SSH allows direct root login", "HIGH", "permitrootlogin yes",
            "Set PermitRootLogin no and use a normal user with sudo.")


def check_ports():
    exposed = set()
    for line in run(["ss", "-tlnH"]).splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        host, _, port = parts[3].rpartition(":")
        if host.startswith("127.") or host == "[::1]":
            continue
        if port.isdigit():
            exposed.add(int(port))
    extra = sorted(exposed - EXPECTED_PORTS)
    if extra:
        risky = {3306, 5432, 6379, 27017, 9200} & set(extra)
        add("unexpected_ports", "Unexpected services listening on all interfaces",
            "HIGH" if risky else "MEDIUM", f"Listening ports: {extra}",
            "Bind internal services to 127.0.0.1 or a unix socket, and close unneeded ports.")


def check_firewall():
    if "Status: active" not in run(["ufw", "status"]):
        add("no_firewall", "Host firewall is not enabled", "MEDIUM", "ufw status is not active",
            "Enable ufw with default-deny incoming and allow only 22 and 80/443.")


def check_updates():
    n = sum(1 for line in run(["apt", "list", "--upgradable"]).splitlines() if "/" in line)
    if n:
        add("pending_updates", f"{n} package updates pending",
            "HIGH" if n > 20 else "MEDIUM" if n > 5 else "LOW", f"{n} upgradable packages",
            "Run apt update && apt upgrade, and enable unattended-upgrades for security patches.")


def http_get(path):
    req = urllib.request.Request(APP_URL + path, headers={"User-Agent": "soc-audit"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read(200000).decode("utf-8", "replace")
    except OSError:
        return None, {}, ""


def check_web():
    status, _, body = http_get("/soc-audit-nonexistent/")
    if "DEBUG = True" in body:
        add("django_debug", "Django DEBUG mode is enabled", "HIGH", "Debug error page returned",
            "Set DEBUG = False in production; debug pages leak settings, paths and code.")
    status, h, _ = http_get("/")
    if status is None:
        return
    if "content-security-policy" not in h:
        add("no_csp", "No Content-Security-Policy header", "MEDIUM", "Header missing",
            "Add a CSP header (Nginx add_header or django-csp) to limit XSS impact.")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        add("no_nosniff", "Missing X-Content-Type-Options header", "LOW", "Header missing",
            "Add X-Content-Type-Options: nosniff.")
    if re.search(r"\d", h.get("server", "")):
        add("server_version", "Web server version disclosed", "LOW", f"Server: {h['server']}",
            "Set server_tokens off; in the Nginx http block.")
    if APP_URL.startswith("http://"):
        add("no_tls", "Application served over plain HTTP", "MEDIUM", f"{APP_URL} has no TLS",
            "Terminate TLS in Nginx (Let's Encrypt) and redirect HTTP to HTTPS.")


def report():
    body = json.dumps({"host": HOST, "findings": findings}).encode()
    req = urllib.request.Request(SOC_URL, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-API-Key": API_KEY})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            print("reported to SOC:", r.read().decode())
    except urllib.error.URLError as e:
        print("could not report to SOC:", e)


if __name__ == "__main__":
    for check in (check_ssh, check_ports, check_firewall, check_updates, check_web):
        try:
            check()
        except Exception as e:
            print(f"{check.__name__} failed: {e}")
    for f in findings:
        print(f"[{f['severity']}] {f['title']}")
    report()