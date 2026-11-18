import hmac
from django.conf import settings
from rest_framework import serializers
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.response import Response
from .models import Event
from .rules import run_rules
from django.contrib.auth.decorators import login_required
from django.shortcuts import render
from .models import Alert



class EventSerializer(serializers.ModelSerializer):
    class Meta:
        model = Event
        fields = ["timestamp", "host", "source", "event_type", "src_ip", "username", "raw"]

@api_view(["POST"])
@authentication_classes([])
@permission_classes([])
def ingest(request):
    key = request.headers.get("X-API-Key", "").encode()
    expected = settings.INGEST_API_KEY.encode()
    if not expected or not hmac.compare_digest(key, expected):
        return Response({"detail": "unauthorized"}, status=401)

    items = request.data if isinstance(request.data, list) else [request.data]
    if len(items) > 500:
        return Response({"detail": "batch too large"}, status=400)

    ser = EventSerializer(data=items, many=True)
    ser.is_valid(raise_exception=True)
    saved = ser.save()
    run_rules(saved)
    return Response({"ingested": len(items)}, status=201)

@login_required
def live(request):
    return render(request, "core/live.html", {"alerts": Alert.objects.order_by("-timestamp")[:20]})
