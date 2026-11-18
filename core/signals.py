from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from django.db.models.signals import post_save
from django.dispatch import receiver

from .models import Alert
from .notify import notify


@receiver(post_save, sender=Alert)
def push_alert(sender, instance, created, **kwargs):
    if not created:
        return
    data = {"id": instance.id, "timestamp": instance.timestamp.isoformat(),
            "severity": instance.severity, "rule": instance.rule, "title": instance.title,
            "src_ip": instance.src_ip, "description": instance.description,
            "mitre": instance.mitre, "mitigation": instance.mitigation,
            "status": instance.status}
    async_to_sync(get_channel_layer().group_send)("alerts", {"type": "alert.message", "data": data})
    notify(instance)