from django.utils import timezone
from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.models import record_audit
from scans.models import Finding, ScanJob

from .providers import (
    AIProviderError,
    deterministic_finding_fallback,
    deterministic_scan_summary_fallback,
    get_providers_status,
    invoke_structured_llm,
)
from .sanitizer import build_finding_prompt, build_scan_summary_prompt
from .schemas import FindingTriageOutput, ScanSummaryOutput


def _is_admin(user) -> bool:
    return bool(user.is_staff or user.is_superuser or getattr(user, "role", None) == "admin")


class AIProvidersListView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        return Response({"providers": get_providers_status()})


class FindingAITriageView(APIView):
    permission_classes = [permissions.IsAuthenticated]
    throttle_scope = "ai"

    def post(self, request, finding_id: int):
        qs = Finding.objects.select_related("scan_job")
        if not _is_admin(request.user):
            qs = qs.filter(owner=request.user)
        finding = qs.filter(pk=finding_id).first()
        if not finding:
            return Response({"error": "Finding not found."}, status=status.HTTP_404_NOT_FOUND)

        provider = request.data.get("provider")
        model_override = request.data.get("model")
        force = bool(request.data.get("force", False))

        if finding.ai_triage and not force and not provider:
            return Response(finding.ai_triage)

        system_prompt, user_prompt = build_finding_prompt(finding)
        fallback_reason = ""
        try:
            output, provider_used, model_used = invoke_structured_llm(
                requested_provider=provider,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                schema_cls=FindingTriageOutput,
                model_override=model_override,
            )
        except AIProviderError as exc:
            if provider and provider != "auto":
                return Response({"error": str(exc)}, status=status.HTTP_502_BAD_GATEWAY)
            output = deterministic_finding_fallback(finding)
            provider_used = "deterministic-fallback"
            model_used = "rule-based"
            fallback_reason = str(exc)

        payload = {
            **output.model_dump(),
            "provider_used": provider_used,
            "model_used": model_used,
            "fallback_reason": fallback_reason,
            "generated_at": timezone.now().isoformat(),
        }
        finding.ai_triage = payload
        finding.save(update_fields=["ai_triage", "updated_at"])

        record_audit(
            actor=request.user,
            action="ai.finding_triage",
            resource_type="finding",
            resource_id=str(finding.id),
            metadata={"provider": provider_used, "model": model_used},
            request=request,
        )
        return Response(payload, status=status.HTTP_200_OK)


class ScanAISummaryView(APIView):
    permission_classes = [permissions.IsAuthenticated]
    throttle_scope = "ai"

    def post(self, request, scan_id: int):
        qs = ScanJob.objects.prefetch_related("findings")
        if not _is_admin(request.user):
            qs = qs.filter(owner=request.user)
        scan = qs.filter(pk=scan_id).first()
        if not scan:
            return Response({"error": "Scan job not found."}, status=status.HTTP_404_NOT_FOUND)

        provider = request.data.get("provider")
        model_override = request.data.get("model")
        findings = list(scan.findings.all())

        system_prompt, user_prompt = build_scan_summary_prompt(scan, findings)
        fallback_reason = ""
        try:
            output, provider_used, model_used = invoke_structured_llm(
                requested_provider=provider,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                schema_cls=ScanSummaryOutput,
                model_override=model_override,
            )
        except AIProviderError as exc:
            if provider and provider != "auto":
                return Response({"error": str(exc)}, status=status.HTTP_502_BAD_GATEWAY)
            output = deterministic_scan_summary_fallback(scan, findings)
            provider_used = "deterministic-fallback"
            model_used = "rule-based"
            fallback_reason = str(exc)

        payload = {
            **output.model_dump(),
            "provider_used": provider_used,
            "model_used": model_used,
            "fallback_reason": fallback_reason,
            "generated_at": timezone.now().isoformat(),
        }
        scan.ai_summary = payload
        scan.save(update_fields=["ai_summary"])

        record_audit(
            actor=request.user,
            action="ai.scan_summary",
            resource_type="scan_job",
            resource_id=str(scan.id),
            metadata={"provider": provider_used, "model": model_used},
            request=request,
        )
        return Response(payload, status=status.HTTP_200_OK)
