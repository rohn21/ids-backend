from django.urls import path

from .views import (
    ThreatIndicatorListCreateView,
    ThreatIntelLookupView,
    ThreatIntelStatsView,
    ThreatIntelSyncView,
)

app_name = "threat_intel"

urlpatterns = [
    path("stats/", ThreatIntelStatsView.as_view(), name="stats"),
    path("lookup/", ThreatIntelLookupView.as_view(), name="lookup"),
    path("sync/", ThreatIntelSyncView.as_view(), name="sync"),
    path("indicators/", ThreatIndicatorListCreateView.as_view(), name="indicators"),
]
