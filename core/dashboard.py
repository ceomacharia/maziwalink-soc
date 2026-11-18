import json
import csv
from collections import defaultdict
from datetime import datetime, timedelta, timezone as dt_tz

from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.http import JsonResponse, HttpResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from .models import Alert, Event, Finding

SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANGES = {1, 6, 24, 168}


def _hours(request):
    try:
        h = int(request.GET.get("hours", 24))
    except ValueError:
        h = 24
    return h if h in RANGES else 24


def _filtered_alerts(request):
    qs = Alert.objects.filter(timestamp__gte=timezone.now() - timedelta(hours=_hours(request)))
    sev = request.GET.get("severity")
    if sev in SEVERITIES:
        qs = qs.filter(severity=sev)
    status = request.GET.get("status")
    if status in dict(Alert.STATUSES):
        qs = qs.filter(status=status)
    rule = request.GET.get("rule")
    if rule:
        qs = qs.filter(rule=rule[:50])
    ip = request.GET.get("ip", "").strip()
    if ip:
        qs = qs.filter(src_ip__startswith=ip[:45])
    q = request.GET.get("q", "").strip()
    if q:
        qs = qs.filter(Q(title__icontains=q[:100]) | Q(description__icontains=q[:100]))
    return qs


def _alert_dict(a):
    return {"id": a.id, "timestamp": a.timestamp.isoformat(), "severity": a.severity,
            "rule": a.rule, "title": a.title, "src_ip": a.src_ip, "description": a.description,
            "mitre": a.mitre, "mitigation": a.mitigation, "status": a.status,
            "event_count": a.event_count}


@login_required
def dashboard(request):
    return render(request, "core/dashboard.html")


@login_required
@require_GET
def alerts_api(request):
    qs = _filtered_alerts(request).order_by("-timestamp")[:200]
    return JsonResponse({"alerts": [_alert_dict(a) for a in qs]})


@login_required
@require_GET
def stats_api(request):
    hours = _hours(request)
    now = timezone.now()
    since = now - timedelta(hours=hours)
    alerts = Alert.objects.filter(timestamp__gte=since)
    events = Event.objects.filter(timestamp__gte=since)

    by_sev = {s: 0 for s in SEVERITIES}
    for r in alerts.values("severity").annotate(n=Count("id")):
        by_sev[r["severity"]] = r["n"]
    by_rule = list(alerts.values("rule").annotate(n=Count("id")).order_by("-n")[:10])
    top_ips = list(alerts.exclude(src_ip__isnull=True).values("src_ip")
                   .annotate(n=Count("id")).order_by("-n")[:5])
    by_source = list(events.values("source").annotate(n=Count("id")).order_by("-n"))

    # alerts over time, bucketed to suit the selected range
    step = 60 if hours <= 1 else 300 if hours <= 6 else 1800 if hours <= 24 else 3600
    counts = defaultdict(lambda: defaultdict(int))
    for ts, sev in alerts.values_list("timestamp", "severity"):
        counts[int(ts.timestamp()) // step * step][sev] += 1
    labels, series = [], {s: [] for s in SEVERITIES}
    fmt = "%H:%M" if hours <= 24 else "%d %b %H:%M"
    first = int(since.timestamp()) // step * step
    last = int(now.timestamp()) // step * step
    for t in range(first, last + step, step):
        labels.append(datetime.fromtimestamp(t, dt_tz.utc).strftime(fmt))
        for s in SEVERITIES:
            series[s].append(counts[t][s])

    open_alerts = alerts.exclude(status="resolved")
    return JsonResponse({
        "kpi": {"events": events.count(), "alerts": alerts.count(),
                "open": open_alerts.count(),
                "critical_open": open_alerts.filter(severity="CRITICAL").count()},
        "by_severity": by_sev, "by_rule": by_rule, "top_ips": top_ips, "by_source": by_source,
        "timeline": {"labels": labels, "series": series},
    })


@login_required
@require_POST
def set_status(request, pk):
    try:
        status = json.loads(request.body or "{}").get("status")
    except ValueError:
        status = None
    if status not in dict(Alert.STATUSES):
        return JsonResponse({"error": "invalid status"}, status=400)
    if not Alert.objects.filter(pk=pk).update(status=status):
        return JsonResponse({"error": "not found"}, status=404)
    return JsonResponse({"id": pk, "status": status})

@login_required
@require_GET
def findings_api(request):
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    rows = sorted(Finding.objects.all(), key=lambda f: (f.status != "open", rank[f.severity]))
    return JsonResponse({"findings": [
        {"id": f.id, "host": f.host, "title": f.title, "severity": f.severity,
         "evidence": f.evidence, "mitigation": f.mitigation, "status": f.status,
         "last_seen": f.last_seen.isoformat()} for f in rows[:100]]})

def _safe(value):
    """Stop spreadsheet formula injection: alert text is attacker-controlled."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@login_required
@require_GET
def export_csv(request):
    resp = HttpResponse(content_type="text/csv")
    resp["Content-Disposition"] = 'attachment; filename="soc_alerts.csv"'
    w = csv.writer(resp)
    w.writerow(["timestamp", "severity", "rule", "src_ip", "title", "mitre", "status", "description", "mitigation"])
    for a in _filtered_alerts(request).order_by("-timestamp"):
        w.writerow([_safe(x) for x in (a.timestamp.isoformat(), a.severity, a.rule, a.src_ip, a.title,
                                       a.mitre, a.status, a.description, a.mitigation)])
    return resp