from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import DashboardAnalyticsView, FindingViewSet, ScanJobViewSet

app_name = "scans"

router = DefaultRouter()
router.register(r"scans", ScanJobViewSet, basename="scan")
router.register(r"findings", FindingViewSet, basename="finding")

urlpatterns = [
    path("dashboard/", DashboardAnalyticsView.as_view(), name="dashboard"),
    path("", include(router.urls)),
]
