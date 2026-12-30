from django.urls import path

from .views import AIProvidersListView, FindingAITriageView, ScanAISummaryView

app_name = "ai_copilot"

urlpatterns = [
    path("providers/", AIProvidersListView.as_view(), name="providers"),
    path("findings/<int:finding_id>/triage/", FindingAITriageView.as_view(), name="finding_triage"),
    path("scans/<int:scan_id>/summary/", ScanAISummaryView.as_view(), name="scan_summary"),
]
