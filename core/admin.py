from django.contrib import admin
from .models import Event, Alert

@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = ("timestamp", "severity", "rule", "src_ip", "status", "event_count")
    list_filter = ("severity", "rule", "status")

@admin.register(Event)
class EventAdmin(admin.ModelAdmin):
    list_display = ("timestamp", "source", "event_type", "src_ip", "username")
    list_filter = ("source", "event_type")