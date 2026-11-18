import re
from datetime import timedelta
from urllib.parse import unquote_plus
from .models import Event, Alert

COOLDOWN = timedelta(minutes=5)


def raise_alert(rule, title, severity, ip, desc, count, mitre, mitigation, ts):
    """Create an alert unless the same rule already fired for this IP recently."""
    if Alert.objects.filter(rule=rule, src_ip=ip, timestamp__gte=ts - COOLDOWN).exists():
        return None
    return Alert.objects.create(rule=rule, title=title, severity=severity, src_ip=ip,
                                description=desc, event_count=count, mitre=mitre,
                                mitigation=mitigation, timestamp=ts)


# ---------- Windowed rule: brute force ----------
def rule_brute_force(ip, now):
    fails_60s = Event.objects.filter(src_ip=ip, event_type="login_failed",
                                     timestamp__gt=now - timedelta(seconds=60),
                                     timestamp__lte=now)
    n = fails_60s.count()
    if n >= 5:
        users = fails_60s.values("username").distinct().count()
        raise_alert("brute_force", "Brute-force login attempt", "HIGH", ip,
                    f"{n} failed logins from {ip} in 60 seconds, targeting {users} account(s).",
                    n, "T1110",
                    "Rate-limit or lock out after repeated failures (e.g. django-axes), "
                    "require MFA, and block the source IP at the firewall.", now)

    # Escalation: a successful login shortly after many failures suggests the attacker got in
    fails_5m = Event.objects.filter(src_ip=ip, event_type="login_failed",
                                    timestamp__gt=now - timedelta(minutes=5),
                                    timestamp__lte=now).count()
    ok = Event.objects.filter(src_ip=ip, event_type="login_ok",
                              timestamp__gt=now - timedelta(minutes=5),
                              timestamp__lte=now).exists()
    if ok and fails_5m >= 5:
        raise_alert("brute_force_success", "Possible account compromise after brute force",
                    "CRITICAL", ip,
                    f"A successful login from {ip} followed {fails_5m} failed attempts.",
                    fails_5m, "T1110",
                    "Force a password reset for the account, revoke active sessions, "
                    "and review the account's recent activity.", now)


# ---------- Per-event rules: web attacks ----------
REQ_RE = re.compile(r'"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+)')

WEB_RULES = [
    ("web_sqli", "SQL injection attempt", "HIGH", "T1190",
     re.compile(r"union\s+select|\bor\s+1\s*=\s*1|sleep\s*\(|information_schema|'\s*or\s*'", re.I),
     "Use the ORM or parameterized queries only, validate input, and consider a WAF."),
    ("web_xss", "Cross-site scripting attempt", "MEDIUM", "T1190",
     re.compile(r"<script|javascript:|onerror\s*=|onload\s*=", re.I),
     "Escape all output, set a Content-Security-Policy header, and validate input."),
    ("web_traversal", "Path traversal attempt", "HIGH", "T1190",
     re.compile(r"\.\./|/etc/passwd", re.I),
     "Never build file paths from user input; canonicalize paths and restrict file permissions."),
]
TOOL_RE = re.compile(r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|hydra", re.I)


def web_attack_rules(ev):
    ip, ts = ev.src_ip, ev.timestamp
    m = REQ_RE.search(ev.raw)
    if m:
        path = unquote_plus(m.group(1))
        for rule, title, sev, mitre, pattern, mitigation in WEB_RULES:
            if pattern.search(path):
                raise_alert(rule, title, sev, ip,
                            f"Suspicious request from {ip}: {path[:150]}", 1, mitre, mitigation, ts)
    if TOOL_RE.search(ev.raw):
        raise_alert("scanner_tool", "Attack tool signature detected", "MEDIUM", ip,
                    f"Request from {ip} carries a known scanner/attack tool signature.", 1,
                    "T1595", "Block the source IP and rate-limit unauthenticated traffic.", ts)

SIG_RE = re.compile(r"^(.*?) \| sev=(\d)")
IDS_SEVERITY = {"1": "HIGH", "2": "MEDIUM", "3": "LOW"}

def ids_rule(ev):
    m = SIG_RE.match(ev.raw)
    sig, sev = (m.group(1), m.group(2)) if m else ("IDS alert", "3")
    if "port scan" in sig.lower():
        raise_alert("port_scan", "Port scan detected", "MEDIUM", ev.src_ip,
                    f"Suricata observed {ev.src_ip} probing many ports on the target ({sig}).",
                    1, "T1046",
                    "Block the source IP, expose only the ports you need, and use a default-deny "
                    "host firewall (ufw).", ev.timestamp)
    else:
        raise_alert("ids_signature", f"IDS: {sig[:120]}", IDS_SEVERITY.get(sev, "LOW"), ev.src_ip,
                    f"Suricata signature matched: {sig}", 1, "", "Investigate the source and review the signature.", ev.timestamp)

MALWARE_RE = re.compile(r"file=(.+?) signature=(\S+) sha256=(\S+) action=(\S+)")
MALWARE_MITRE = {"PHP-Webshell": "T1505.003", "Reverse-Shell": "T1059.004"}


def malware_rule(ev):
    m = MALWARE_RE.search(ev.raw)
    if not m:
        return
    path, sig, digest, action = m.groups()
    desc = f"{sig} detected in {path} (sha256 {digest[:16]}...). Action taken: {action}."
    if Alert.objects.filter(rule="malware", description=desc, timestamp=ev.timestamp).exists():
        return
    Alert.objects.create(
        rule="malware", title=f"Malware detected: {sig}", severity="CRITICAL", src_ip=None,
        description=desc, event_count=1, mitre=MALWARE_MITRE.get(sig, ""), timestamp=ev.timestamp,
        mitigation="Keep the file quarantined, identify which account or process uploaded it, "
                   "scan the rest of the host, and restrict upload types and execute permissions "
                   "on the upload directory.")

def run_rules(events):
    latest_by_ip = {}
    for ev in events:
        if ev.src_ip:
            latest_by_ip[ev.src_ip] = max(latest_by_ip.get(ev.src_ip, ev.timestamp), ev.timestamp)
        if ev.source == "nginx":
            web_attack_rules(ev)
        elif ev.source == "suricata":
            ids_rule(ev)
        elif ev.source == "malware":
            malware_rule(ev)
    for ip, ts in latest_by_ip.items():
        rule_brute_force(ip, ts)