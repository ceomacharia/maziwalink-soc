import hmac

from django.conf import settings
from django.utils import timezone
from rest_framework import serializers
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.response import Response

from .models import Finding


class FindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Finding
        fields = ["check_id", "title", "severity", "evidence", "mitigation"]


@api_view(["POST"])
@authentication_classes([])
@permission_classes([])
def findings_ingest(request):
    key = request.headers.get("X-API-Key", "").encode()
    expected = settings.INGEST_API_KEY.encode()
    if not expected or not hmac.compare_digest(key, expected):
        return Response({"detail": "unauthorized"}, status=401)

    data = request.data
    if not isinstance(data, dict):
        return Response({"detail": "invalid payload"}, status=400)
    host = str(data.get("host", ""))[:100]
    items = data.get("findings")
    if not host or not isinstance(items, list) or len(items) > 200:
        return Response({"detail": "invalid payload"}, status=400)

    now, seen = timezone.now(), set()
    for item in items:
        ser = FindingSerializer(data=item)
        ser.is_valid(raise_exception=True)
        d = ser.validated_data
        seen.add(d["check_id"])
        Finding.objects.update_or_create(host=host, check_id=d["check_id"],
                                         defaults={**d, "status": "open", "last_seen": now})
    # anything previously open that this scan no longer reports has been remediated
    Finding.objects.filter(host=host, status="open").exclude(check_id__in=seen) \
        .update(status="fixed", last_seen=now)
    return Response({"open": len(seen)}, status=201)