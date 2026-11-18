#!/usr/bin/env python3

import json, os, re, socket, sys, time
import urllib.request, urllib.error
from datetime import datetime, timezone

SOC_URL = os.environ.get("SOC_URL", "http://192.168.56.1:8001/api/ingest/")
API_KEY = os.environ["SOC_INGEST_KEY"]
HOST = socket.gethostname()

DJANGO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ \w+ event=(\w+) user=(\S*) ip=(\S+)")
NGINX_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "')


def parse_django(line):
    m = DJANGO_RE.match(line)
    if not m:
        return None
    ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    ip = m.group(4)
    return {"timestamp": ts.isoformat(), "source": "django", "event_type": m.group(2),
            "src_ip": None if ip == "unknown" else ip, "username": m.group(3), "raw": line}


def parse_nginx(line):
    m = NGINX_RE.match(line)
    if not m:
        return None
    ts = datetime.strptime(m.group(2), "%d/%b/%Y:%H:%M:%S %z")
    return {"timestamp": ts.isoformat(), "source": "nginx", "event_type": "http_request",
            "src_ip": m.group(1), "username": "", "raw": line}

SSH_FAIL_RE = re.compile(r"^(\S+) \S+ sshd(?:\[\d+\])?: Failed password for (?:invalid user )?(\S+) from (\S+) port")
SSH_OK_RE = re.compile(r"^(\S+) \S+ sshd(?:\[\d+\])?: Accepted \w+ for (\S+) from (\S+) port")


def parse_ssh(line):
    for rx, etype in ((SSH_FAIL_RE, "login_failed"), (SSH_OK_RE, "login_ok")):
        m = rx.match(line)
        if m:
            return {"timestamp": datetime.fromisoformat(m.group(1)).isoformat(), "source": "ssh",
                    "event_type": etype, "username": m.group(2), "src_ip": m.group(3), "raw": line}
    return None


def parse_suricata(line):
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if d.get("event_type") != "alert":
        return None
    a = d.get("alert", {})
    ts = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", d["timestamp"])
    raw = (f'{a.get("signature", "")} | sev={a.get("severity", 3)} | {d.get("proto", "")} '
           f'{d.get("src_ip")}:{d.get("src_port")} -> {d.get("dest_ip")}:{d.get("dest_port")}')
    return {"timestamp": datetime.fromisoformat(ts).isoformat(), "source": "suricata",
            "event_type": "ids_alert", "src_ip": d.get("src_ip"), "username": "", "raw": raw}

MALWARE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ \w+ event=malware_detected file=(.+?) signature=(\S+) sha256=(\S+) action=(\S+)")


def parse_malware(line):
    m = MALWARE_RE.match(line)
    if not m:
        return None
    ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return {"timestamp": ts.isoformat(), "source": "malware", "event_type": "malware_detected",
            "src_ip": None, "username": "", "raw": line}

class Tailer:
    def __init__(self, path, parser, from_start):
        self.path, self.parser = path, parser
        self.start_at_end = not from_start
        self.f = None
        self.inode = None

    def _open(self):
        self.f = open(self.path, "r", errors="replace")
        self.inode = os.fstat(self.f.fileno()).st_ino
        if self.start_at_end:
            self.f.seek(0, os.SEEK_END)
        self.start_at_end = False  # after rotation, read the new file from the top

    def read_events(self):
        if self.f is None:
            try:
                self._open()
            except (FileNotFoundError, PermissionError) as e:
                print(f"cannot open {self.path}: {e}", file=sys.stderr)
                return []
        events = []
        while True:
            pos = self.f.tell()
            line = self.f.readline()
            if not line:
                break
            if not line.endswith("\n"):      # partial line, wait for the rest
                self.f.seek(pos)
                break

            try:
                ev = self.parser(line.rstrip("\n"))
            except Exception as e:
                print(f"skipping unparsable line: {e}", file=sys.stderr)
                ev = None

            if ev:
                events.append(ev)
        try:                                  # detect log rotation
            st = os.stat(self.path)
            if st.st_ino != self.inode or st.st_size < self.f.tell():
                self.f.close()
                self.f = None
        except FileNotFoundError:
            pass
        return events


def send(batch):
    body = json.dumps([{**e, "host": HOST} for e in batch]).encode()
    req = urllib.request.Request(SOC_URL, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-API-Key": API_KEY})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status == 201


def main():
    from_start = "--from-start" in sys.argv
    tailers = [Tailer("/var/log/maziwalink/security.log", parse_django, from_start),
               Tailer("/var/log/nginx/access.log", parse_nginx, from_start),
               Tailer("/var/log/auth.log", parse_ssh, from_start),
               Tailer("/var/log/suricata/eve.json", parse_suricata, from_start),
               Tailer("/var/log/maziwalink/malware.log", parse_malware, from_start)]
    pending = []
    print(f"shipper started, sending to {SOC_URL}")
    while True:
        for t in tailers:
            pending.extend(t.read_events())
        pending = pending[-10000:]            # cap memory if the SOC is down for long
        if pending:
            batch = pending[:500]
            try:
                if send(batch):
                    pending = pending[len(batch):]
                    print(f"shipped {len(batch)} events")
            except urllib.error.HTTPError as e:
                if e.code == 401:
                    sys.exit("API key rejected by SOC")
                print(f"dropping bad batch ({e.code}): {e.read()[:200]}", file=sys.stderr)
                pending = pending[len(batch):]
            except (urllib.error.URLError, OSError) as e:
                print(f"SOC unreachable, will retry: {e}", file=sys.stderr)
                time.sleep(3)
        time.sleep(1)


if __name__ == "__main__":
    main()