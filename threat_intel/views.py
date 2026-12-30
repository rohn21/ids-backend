from django.db.models import Count
from rest_framework import generics, permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.models import record_audit

from .feeds import seed_baseline_indicators, sync_all_open_source_feeds
from .models import FeedSyncRun, ThreatIndicator
from .serializers import FeedSyncRunSerializer, ThreatIndicatorSerializer


class ThreatIntelStatsView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        by_source = list(
            ThreatIndicator.objects.filter(is_active=True)
            .values("source")
            .annotate(count=Count("id"))
        )
        by_type = list(
            ThreatIndicator.objects.filter(is_active=True)
            .values("indicator_type")
            .annotate(count=Count("id"))
        )
        recent_runs = FeedSyncRunSerializer(FeedSyncRun.objects.all()[:12], many=True).data
        return Response(
            {
                "total_indicators": ThreatIndicator.objects.filter(is_active=True).count(),
                "by_source": by_source,
                "by_type": by_type,
                "recent_sync_runs": recent_runs,
            }
        )


class ThreatIntelLookupView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        query = (request.query_params.get("q") or "").strip()
        if not query:
            return Response({"error": "Query parameter 'q' is required."}, status=status.HTTP_400_BAD_REQUEST)
        matches = ThreatIndicator.objects.filter(is_active=True, value__icontains=query)[:50]
        return Response(
            {
                "query": query,
                "match_count": len(matches),
                "matches": ThreatIndicatorSerializer(matches, many=True).data,
            }
        )


class ThreatIntelSyncView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        mode = request.data.get("mode", "baseline")
        if mode == "full":
            runs = sync_all_open_source_feeds()
            record_audit(
                actor=request.user,
                action="threat_intel.sync_full",
                resource_type="threat_intel",
                request=request,
            )
            return Response(
                {
                    "detail": "Open-source threat intelligence sync completed.",
                    "runs": FeedSyncRunSerializer(runs, many=True).data,
                }
            )
        count = seed_baseline_indicators()
        return Response(
            {"detail": "Baseline indicators seeded.", "records_seeded": count},
            status=status.HTTP_200_OK,
        )


class ThreatIndicatorListCreateView(generics.ListCreateAPIView):
    serializer_class = ThreatIndicatorSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        qs = ThreatIndicator.objects.filter(is_active=True)
        ind_type = self.request.query_params.get("type")
        source = self.request.query_params.get("source")
        if ind_type:
            qs = qs.filter(indicator_type=ind_type.upper())
        if source:
            qs = qs.filter(source=source.upper())
        return qs
