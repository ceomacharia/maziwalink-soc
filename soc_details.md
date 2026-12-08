MaziwaLink SOC — Project Overview

This document explains what this project is and how it works, for anyone joining or reviewing the codebase.

What this is

A small but functional Security Operations Center (SOC): a system that watches a monitored application and its server, detects attacks in real time, and gives an analyst a dashboard to triage and respond to them.

The monitored system in this build is MaziwaLink, a Django SaaS application. The SOC itself is a separate system that MaziwaLink's logs and traffic feed into.

A SOC does five things, and this project implements all five:

.Collect security-relevant data from multiple sources
.Detect attacks by correlating that data against rules
.Alert an analyst in real time, with severity and context
.Diagnose weaknesses in the monitored system and verify when they're fixed
.Visualize all of the above on a dashboard, so an analyst can actually use it

How it's laid out;
Three machines, on one isolated network:

Machine	Role
.Target	Ubuntu Server VM running MaziwaLink (Nginx + Gunicorn + Django), plus the sensors that watch it
.SOC	Runs the backend, database, detection rules and dashboard
.Attacker (Kali Linux)	Used only for testing: generates real attack traffic against the Target

Attacker --> Target (MaziwaLink + sensors) --> Collector --> SOC (API, rules, DB) --> Dashboard
Data collection

The Target runs five sensors, each watching a different layer:

Sensor	What it watches	What it reveals
.Django security log	-  Login signals (user_login_failed, user_logged_in)	Who's trying to log in, and failing
.Nginx access log	-   Every HTTP request	Web-based attacks (SQL injection, XSS, path traversal)
.SSH auth.log (via rsyslog)	-  OS-level authentication	Brute force against the server itself
.Suricata (network IDS)	-   Raw network traffic	Port scans and other network-level probing that never touches an application log
.Malware watcher	-   New files in an upload directory, Malicious file uploads (matched against known signatures, then quarantined)

A Python log shipper (shipper.py) runs on the Target. It tails all five sources, parses each log format into one common structure (a normalized "event": timestamp, source, event type, source IP, username, raw text), batches them, and sends them to the SOC's ingestion API over HTTPS with an API key. It handles log rotation, buffers events if the SOC is temporarily unreachable, and never crashes on a malformed line.

A separate vulnerability auditor (audit.py) runs on demand on the Target. It checks things logs can't tell you: SSH configuration, open ports, firewall status, pending OS updates, and HTTP security headers on the web app. It reports "findings" to the SOC the same way the shipper reports events, and automatically marks a finding as resolved once a re-scan no longer detects it.

The SOC backend

Built with Django and Django REST Framework.

.Ingestion API (/api/ingest/, /api/findings/) — accepts events and findings from the Target, authenticated by a shared API key, with input validation and size limits.
.Event store — every event is saved to the database in its normalized form.
Detection engine (rules.py) — runs after every batch of events. Each rule asks a specific question of the event stream (e.g. "has this IP failed 5+ logins in the last 60 seconds?") and raises an alert when the answer is yes. Alerts carry a severity (LOW/MEDIUM/HIGH/CRITICAL), a timestamp, the triggering rule, a MITRE ATT&CK technique ID, and a recommended mitigation.
.Real-time delivery — when an alert is created, a signal pushes it over a WebSocket (via Django Channels) to any connected dashboard, so new alerts appear without a page refresh.

What it currently detects:
Attack type	How it's detected
.Brute-force login (web and SSH)	Threshold of failed logins per IP, within a time window
Account compromise after brute force	A successful login shortly after repeated failures
.SQL injection, XSS, path traversal	Pattern matching on decoded request paths
Known attack tooling	Signatures in the request (sqlmap, nikto, hydra, etc.)
.Port scanning	Suricata network-level rule
.Malicious file uploads	Signature match on new files, with automatic quarantine

Duplicate alerts from the same ongoing attack are suppressed with a cooldown, so the analyst isn't flooded with repeats of the same thing.

The dashboard

A single page served by the SOC backend, with:

Summary indicators — events collected, alerts raised, open alerts, open critical alerts
Charts — alerts over time (by severity), severity breakdown, alerts by rule, top attacker IPs, events by source. Charts are clickable and filter the view below them.
Incident timeline — a chronological list of alerts. Each one expands to show its full description, MITRE technique and recommended mitigation, with buttons to mark it new, investigating, or resolved.
Filters — time range, severity, status, rule, source IP, free-text search
Vulnerability findings panel — shows open vs. fixed findings from the auditor
CSV export — exports the currently filtered alert list

The dashboard updates live as new alerts arrive, over the same WebSocket connection the backend uses to push them.

Security measures built into the SOC itself

Since this is a system handling attack data, the SOC had to defend itself too:

Shared API key, compared in constant time, required for every ingestion request
Login required for the dashboard, all JSON APIs, and the WebSocket connection
CSRF protection on write endpoints; WebSocket origin validation
All database access goes through Django's ORM — no raw SQL
Alert text (which can contain attacker-controlled input, like a malicious URL) is rendered with textContent in the browser, never inserted as HTML, to prevent it from executing as script
CSV export neutralizes spreadsheet formula injection
Application log lines are sanitized before being written, to prevent an attacker from forging fake log entries via crafted input (a log-injection vulnerability found and fixed during testing)
Input and batch sizes are validated and capped


Project structure
maziwalink-soc/
├── soc/, core/          Django backend: models, ingestion API, detection rules,
│                        dashboard views and templates, tests
├── agent/               Code that runs on the Target: shipper.py, audit.py,
│                        malware_watcher.py
├── target-config/       Config snippets applied on the Target: Nginx directives,
│                        Suricata rules, hardened Django logging hook
├── attacker/            Test scripts used to generate attack traffic for
                         validation (login_attack.py, demo.sh)
