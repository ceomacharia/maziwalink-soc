from django.contrib import admin
from django.urls import path
from core.views import ingest, live
from django.views.generic import RedirectView
from core.dashboard import dashboard, alerts_api, export_csv, stats_api, set_status, findings_api
from core.findings import findings_ingest


urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/ingest/", ingest),
    path("live/", live),
    path("", RedirectView.as_view(url="/dashboard/")),
    path("dashboard/", dashboard),
    path("api/alerts/", alerts_api),
    path("api/alerts/<int:pk>/status/", set_status),
    path("api/stats/", stats_api),
    path("api/findings/", findings_ingest),
    path("api/findings/list/", findings_api),
    path("api/alerts/export/", export_csv),
]