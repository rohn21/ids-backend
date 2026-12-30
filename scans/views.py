from datetime import timedelta

from django.conf import settings
from django.db.models import Count
from django.db.models.functions import TruncDate
from django.http import HttpResponse
from django.utils import timezone
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.models import record_audit
from accounts.permissions import IsOwnerOrAdmin
from assets.models import Asset
from assets.policy import (
    TargetPolicyError,
    check_active_scan_authorization,
    validate_git_repo_url,
    validate_network_target,
)
from scanners.registry import detect_engine_capabilities, get_scanner
from threat_intel.models import ThreatIndicator

from .models import Finding, ScanJob
from .sarif import export_scan_html_report, export_scan_sarif
from .serializers import (
    FindingSerializer,
    ScanJobCreateSerializer,
    ScanJobDetailSerializer,
    ScanJobListSerializer,
)
from .tasks import execute_scan_job, run_scan_job_sync


def _is_admin(user) -> bool:
    return bool(user.is_staff or user.is_superuser or getattr(user, "role", None) == "admin")


class ScanJobViewSet(viewsets.ModelViewSet):
    permission_classes = [IsOwnerOrAdmin]
    parser_classes = [JSONParser, MultiPartParser, FormParser]
    http_method_names = ["get", "post", "delete", "head", "options"]
    throttle_scope = "scan"

    def get_throttles(self):
        if self.action == "create":
            return super().get_throttles()
        return []

    def get_queryset(self):
        qs = ScanJob.objects.select_related("owner", "asset").prefetch_related("findings")
        if not _is_admin(self.request.user):
            qs = qs.filter(owner=self.request.user)
        scan_type = self.request.query_params.get("scan_type")
        verdict = self.request.query_params.get("verdict")
        job_status = self.request.query_params.get("status")
        if scan_type:
            qs = qs.filter(scan_type=scan_type.upper())
        if verdict:
            qs = qs.filter(verdict=verdict.upper())
        if job_status:
            qs = qs.filter(status=job_status.upper())
        return qs

    def get_serializer_class(self):
        if self.action == "create":
            return ScanJobCreateSerializer
        if self.action == "retrieve":
            return ScanJobDetailSerializer
        return ScanJobListSerializer

    def create(self, request, *args, **kwargs):
        serializer = ScanJobCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        scan_type: str = data["scan_type"]
        target: str = (data.get("target") or "").strip()
        uploaded_file = data.get("uploaded_file")
        asset_id = data.get("asset_id")

        asset = None
        if asset_id:
            asset_qs = Asset.objects.all() if _is_admin(request.user) else Asset.objects.filter(owner=request.user)
            asset = asset_qs.filter(pk=asset_id).first()
            if not asset:
                return Response({"error": "Asset not found."}, status=status.HTTP_404_NOT_FOUND)
            if not target:
                target = asset.target

        options: dict = {}
        try:
            scanner = get_scanner(scan_type)
            if scan_type == "FILE_MALWARE":
                if not uploaded_file:
                    return Response(
                        {"error": "uploaded_file is required for FILE_MALWARE scans."},
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                max_bytes = getattr(settings, "MAX_UPLOAD_FILE_SIZE_BYTES", 25 * 1024 * 1024)
                if uploaded_file.size > max_bytes:
                    return Response(
                        {"error": f"Uploaded file exceeds limit of {max_bytes // (1024 * 1024)} MB."},
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                file_bytes = uploaded_file.read()
                target = uploaded_file.name
                options = {"file_bytes": file_bytes, "file_name": uploaded_file.name}
            elif scan_type == "REPO_SECURITY":
                if uploaded_file:
                    target = uploaded_file.name
                    options = {"archive_bytes": uploaded_file.read()}
                else:
                    target = validate_git_repo_url(target)
            else:
                validated = validate_network_target(target, allow_private=False, resolve_dns=False)
                target = validated.normalized_target
                if scanner.is_active:
                    check_active_scan_authorization(request.user, validated.hostname, asset=asset)
        except (TargetPolicyError, ValueError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        scan = ScanJob.objects.create(
            owner=request.user,
            asset=asset,
            scan_type=scan_type,
            target=target,
            status="QUEUED",
        )
        record_audit(
            actor=request.user,
            action="scan.create",
            resource_type="scan_job",
            resource_id=str(scan.id),
            metadata={"scan_type": scan_type, "target": target},
            request=request,
        )

        # File/archive uploads contain raw bytes so execute inline (or via worker if eager disabled & URL-based)
        if scan_type == "FILE_MALWARE" or "archive_bytes" in options or getattr(
            settings, "CELERY_TASK_ALWAYS_EAGER", True
        ):
            scan = run_scan_job_sync(scan.id, options=options)
        else:
            execute_scan_job.delay(scan.id, options=options)

        scan.refresh_from_db()
        return Response(ScanJobDetailSerializer(scan).data, status=status.HTTP_201_CREATED)

    def perform_destroy(self, instance):
        instance.soft_delete()
        record_audit(
            actor=self.request.user,
            action="scan.delete",
            resource_type="scan_job",
            resource_id=str(instance.id),
            request=self.request,
        )

    @action(detail=True, methods=["get"])
    def sarif(self, request, pk=None):
        scan = self.get_object()
        return Response(export_scan_sarif(scan))

    @action(detail=True, methods=["get"])
    def report(self, request, pk=None):
        scan = self.get_object()
        html_doc = export_scan_html_report(scan)
        response = HttpResponse(html_doc, content_type="text/html; charset=utf-8")
        response["Content-Disposition"] = f'inline; filename="security-report-{scan.id}.html"'
        return response


class FindingViewSet(viewsets.ModelViewSet):
    serializer_class = FindingSerializer
    permission_classes = [IsOwnerOrAdmin]
    http_method_names = ["get", "patch", "head", "options"]

    def get_queryset(self):
        qs = Finding.objects.select_related("scan_job", "owner")
        if not _is_admin(self.request.user):
            qs = qs.filter(owner=self.request.user)
        severity = self.request.query_params.get("severity")
        finding_status = self.request.query_params.get("status")
        category = self.request.query_params.get("category")
        scan_job = self.request.query_params.get("scan_job")
        is_kev = self.request.query_params.get("is_kev")
        if severity:
            qs = qs.filter(severity=severity.upper())
        if finding_status:
            qs = qs.filter(status=finding_status.upper())
        if category:
            qs = qs.filter(category=category)
        if scan_job:
            qs = qs.filter(scan_job_id=scan_job)
        if is_kev in {"true", "1"}:
            qs = qs.filter(is_kev=True)
        return qs

    def partial_update(self, request, *args, **kwargs):
        finding = self.get_object()
        new_status = request.data.get("status")
        valid = {choice[0] for choice in Finding.STATUS_CHOICES}
        if new_status not in valid:
            return Response(
                {"error": f"Invalid status. Valid values: {sorted(valid)}"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        finding.status = new_status
        finding.save(update_fields=["status", "updated_at"])
        record_audit(
            actor=request.user,
            action="finding.status_update",
            resource_type="finding",
            resource_id=str(finding.id),
            metadata={"status": new_status},
            request=request,
        )
        return Response(FindingSerializer(finding).data)


class DashboardAnalyticsView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        user = request.user
        is_admin = _is_admin(user)

        scans_qs = ScanJob.objects.all() if is_admin else ScanJob.objects.filter(owner=user)
        findings_qs = Finding.objects.all() if is_admin else Finding.objects.filter(owner=user)
        assets_qs = Asset.objects.all() if is_admin else Asset.objects.filter(owner=user)

        since = timezone.now() - timedelta(days=14)
        daily_trend = list(
            scans_qs.filter(created_at__gte=since)
            .annotate(date=TruncDate("created_at"))
            .values("date", "verdict")
            .annotate(count=Count("id"))
            .order_by("date")
        )
        for item in daily_trend:
            if item["date"]:
                item["date"] = item["date"].isoformat()

        severity_counts = {
            row["severity"]: row["count"]
            for row in findings_qs.filter(status="OPEN").values("severity").annotate(count=Count("id"))
        }
        verdict_counts = {
            row["verdict"]: row["count"]
            for row in scans_qs.values("verdict").annotate(count=Count("id"))
        }
        scan_type_counts = {
            row["scan_type"]: row["count"]
            for row in scans_qs.values("scan_type").annotate(count=Count("id"))
        }
        top_categories = list(
            findings_qs.values("category").annotate(count=Count("id")).order_by("-count")[:8]
        )

        return Response(
            {
                "totals": {
                    "scans": scans_qs.count(),
                    "open_findings": findings_qs.filter(status="OPEN").count(),
                    "critical_high_open": findings_qs.filter(
                        status="OPEN", severity__in=["CRITICAL", "HIGH"]
                    ).count(),
                    "kev_findings": findings_qs.filter(is_kev=True).count(),
                    "assets": assets_qs.count(),
                    "verified_assets": assets_qs.filter(is_verified=True).count(),
                    "threat_indicators": ThreatIndicator.objects.filter(is_active=True).count(),
                },
                "severity_distribution": {
                    sev: severity_counts.get(sev, 0)
                    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                },
                "verdict_distribution": verdict_counts,
                "scan_type_distribution": scan_type_counts,
                "top_categories": top_categories,
                "daily_trend": daily_trend,
                "engine_capabilities": detect_engine_capabilities(),
                "recent_scans": ScanJobListSerializer(scans_qs[:6], many=True).data,
            }
        )
