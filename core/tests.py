from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from .models import Alert, Event, Finding
from .rules import run_rules


def make_event(**kw):
    defaults = dict(timestamp=timezone.now(), host="t", source="django", event_type="login_failed",
                    src_ip="10.0.0.9", username="u", raw="x")
    defaults.update(kw)
    return Event.objects.create(**defaults)


def nginx(path, ua="Mozilla/5.0"):
    raw = f'10.0.0.9 - - [13/Nov/2026:08:00:00 +0000] "GET {path} HTTP/1.1" 200 10 "-" "{ua}"'
    return make_event(source="nginx", event_type="http_request", raw=raw)


class BruteForceRule(TestCase):
    def test_below_threshold_no_alert(self):
        run_rules([make_event() for _ in range(4)])
        self.assertEqual(Alert.objects.count(), 0)

    def test_threshold_raises_high_alert(self):
        run_rules([make_event() for _ in range(5)])
        a = Alert.objects.get(rule="brute_force")
        self.assertEqual((a.severity, a.src_ip), ("HIGH", "10.0.0.9"))

    def test_cooldown_suppresses_duplicates(self):
        evs = [make_event() for _ in range(5)]
        run_rules(evs)
        run_rules(evs)
        self.assertEqual(Alert.objects.filter(rule="brute_force").count(), 1)

    def test_success_after_failures_is_critical(self):
        evs = [make_event() for _ in range(5)] + [make_event(event_type="login_ok")]
        run_rules(evs)
        self.assertTrue(Alert.objects.filter(rule="brute_force_success", severity="CRITICAL").exists())


class WebRules(TestCase):
    def test_sqli(self):
        run_rules([nginx("/?id=1%20UNION%20SELECT%201,2--")])
        self.assertTrue(Alert.objects.filter(rule="web_sqli").exists())

    def test_xss(self):
        run_rules([nginx("/?q=%3Cscript%3Ealert(1)%3C/script%3E")])
        self.assertTrue(Alert.objects.filter(rule="web_xss").exists())

    def test_path_traversal(self):
        run_rules([nginx("/../../etc/passwd")])
        self.assertTrue(Alert.objects.filter(rule="web_traversal").exists())

    def test_scanner_user_agent(self):
        run_rules([nginx("/", ua="sqlmap/1.7")])
        self.assertTrue(Alert.objects.filter(rule="scanner_tool").exists())

    def test_normal_traffic_raises_no_alerts(self):
        run_rules([nginx("/"), nginx("/dashboard/?q=milk+prices"), nginx("/static/app.css")])
        self.assertEqual(Alert.objects.count(), 0)


class MalwareAndIds(TestCase):
    def test_malware_event_is_critical(self):
        raw = "2026-11-13 08:00:00,000 WARNING event=malware_detected file=/up/a.pdf signature=EICAR-Test-File sha256=" + "a" * 64 + " action=quarantined"
        run_rules([make_event(source="malware", event_type="malware_detected", src_ip=None, raw=raw)])
        self.assertTrue(Alert.objects.filter(rule="malware", severity="CRITICAL").exists())

    def test_port_scan_signature(self):
        raw = "LOCAL Possible port scan (SYN) | sev=2 | TCP 10.0.0.9:4444 -> 10.0.0.2:80"
        run_rules([make_event(source="suricata", event_type="ids_alert", raw=raw)])
        self.assertTrue(Alert.objects.filter(rule="port_scan").exists())


@override_settings(INGEST_API_KEY="testkey")
class IngestAPI(TestCase):
    payload = [{"timestamp": "2026-11-13T08:00:00Z", "host": "t", "source": "test",
                "event_type": "hello", "src_ip": "1.2.3.4", "username": "", "raw": "x"}]

    def post(self, payload, key=None):
        extra = {"HTTP_X_API_KEY": key} if key else {}
        return self.client.post("/api/ingest/", data=payload, content_type="application/json", **extra)

    def test_missing_key_rejected(self):
        self.assertEqual(self.post(self.payload).status_code, 401)

    def test_wrong_key_rejected(self):
        self.assertEqual(self.post(self.payload, "nope").status_code, 401)

    def test_valid_key_accepted(self):
        self.assertEqual(self.post(self.payload, "testkey").status_code, 201)
        self.assertEqual(Event.objects.count(), 1)

    def test_malformed_event_rejected(self):
        bad = [dict(self.payload[0], src_ip="not-an-ip")]
        self.assertEqual(self.post(bad, "testkey").status_code, 400)
        self.assertEqual(Event.objects.count(), 0)


@override_settings(INGEST_API_KEY="testkey")
class FindingsAPI(TestCase):
    def send(self, items, key="testkey"):
        return self.client.post("/api/findings/", data={"host": "t", "findings": items},
                                content_type="application/json", HTTP_X_API_KEY=key)

    def test_wrong_key_rejected(self):
        self.assertEqual(self.send([], key="nope").status_code, 401)

    def test_missing_finding_marked_fixed(self):
        a = {"check_id": "a", "title": "A", "severity": "LOW", "evidence": "", "mitigation": "m"}
        b = dict(a, check_id="b", title="B")
        self.send([a, b])
        self.send([a])
        self.assertEqual(Finding.objects.get(check_id="a").status, "open")
        self.assertEqual(Finding.objects.get(check_id="b").status, "fixed")


class AccessControl(TestCase):
    def setUp(self):
        self.alert = Alert.objects.create(timestamp=timezone.now(), rule="r", title="t", severity="LOW",
                                          description="d")

    def test_anonymous_redirected_from_dashboard_and_apis(self):
        for url in ("/dashboard/", "/api/alerts/", "/api/stats/", "/api/findings/list/"):
            self.assertEqual(self.client.get(url).status_code, 302, url)

    def test_anonymous_cannot_change_status(self):
        r = self.client.post(f"/api/alerts/{self.alert.id}/status/", data={"status": "resolved"},
                             content_type="application/json")
        self.assertEqual(r.status_code, 302)

    def test_status_update_and_validation(self):
        get_user_model().objects.create_user("analyst", password="pw12345!")
        self.client.login(username="analyst", password="pw12345!")
        url = f"/api/alerts/{self.alert.id}/status/"
        ok = self.client.post(url, data={"status": "resolved"}, content_type="application/json")
        self.assertEqual(ok.status_code, 200)
        bad = self.client.post(url, data={"status": "hacked"}, content_type="application/json")
        self.assertEqual(bad.status_code, 400)