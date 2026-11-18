from django.db import models
from django.utils import timezone

class Event(models.Model):
    timestamp = models.DateTimeField(db_index=True)
    received_at = models.DateTimeField(auto_now_add=True)
    host = models.CharField(max_length=100)
    source = models.CharField(max_length=30, db_index=True)       # django, nginx, ssh, suricata
    event_type = models.CharField(max_length=50, db_index=True)   # login_failed, http_request, ...
    src_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    username = models.CharField(max_length=150, blank=True)
    raw = models.TextField()

class Alert(models.Model):
    SEVERITIES = [("LOW", "Low"), ("MEDIUM", "Medium"), ("HIGH", "High"), ("CRITICAL", "Critical")]
    STATUSES = [("new", "New"), ("investigating", "Investigating"), ("resolved", "Resolved")]

    timestamp = models.DateTimeField(db_index=True)
    rule = models.CharField(max_length=50, db_index=True)
    title = models.CharField(max_length=200)
    severity = models.CharField(max_length=10, choices=SEVERITIES, db_index=True)
    src_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    description = models.TextField()
    mitre = models.CharField(max_length=20, blank=True)
    mitigation = models.TextField(blank=True)
    event_count = models.IntegerField(default=1)
    status = models.CharField(max_length=15, choices=STATUSES, default="new", db_index=True)

class Finding(models.Model):
    STATUSES = [("open", "Open"), ("fixed", "Fixed")]
    host = models.CharField(max_length=100)
    check_id = models.CharField(max_length=60)
    title = models.CharField(max_length=200)
    severity = models.CharField(max_length=10, choices=Alert.SEVERITIES)
    evidence = models.TextField(blank=True)
    mitigation = models.TextField()
    status = models.CharField(max_length=10, choices=STATUSES, default="open", db_index=True)
    first_seen = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(default=timezone.now)

    class Meta:
        unique_together = [("host", "check_id")]
