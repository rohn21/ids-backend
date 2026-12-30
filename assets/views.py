from django.utils import timezone
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from accounts.models import record_audit
from accounts.permissions import IsAdminRole, IsOwnerOrAdmin

from .models import Asset
from .policy import verify_asset_ownership
from .serializers import AssetSerializer


class AssetViewSet(viewsets.ModelViewSet):
    serializer_class = AssetSerializer
    permission_classes = [IsOwnerOrAdmin]

    def get_queryset(self):
        user = self.request.user
        qs = Asset.objects.select_related("owner")
        if user.is_staff or user.is_superuser or getattr(user, "role", None) == "admin":
            return qs
        return qs.filter(owner=user)

    def perform_create(self, serializer):
        asset = serializer.save(owner=self.request.user)
        record_audit(
            actor=self.request.user,
            action="asset.create",
            resource_type="asset",
            resource_id=str(asset.id),
            metadata={"target": asset.target, "asset_type": asset.asset_type},
            request=self.request,
        )

    def perform_destroy(self, instance):
        instance.soft_delete()
        record_audit(
            actor=self.request.user,
            action="asset.delete",
            resource_type="asset",
            resource_id=str(instance.id),
            request=self.request,
        )

    @action(detail=True, methods=["post"])
    def verify(self, request, pk=None):
        asset = self.get_object()
        method = request.data.get("method", "DNS_TXT")
        ok, message = verify_asset_ownership(asset, method)
        if ok:
            asset.is_verified = True
            asset.verification_method = method
            asset.verified_at = timezone.now()
            asset.save(update_fields=["is_verified", "verification_method", "verified_at"])
            record_audit(
                actor=request.user,
                action="asset.verify",
                resource_type="asset",
                resource_id=str(asset.id),
                metadata={"method": method},
                request=request,
            )
            return Response(
                {"verified": True, "message": message, "asset": AssetSerializer(asset).data}
            )
        return Response({"verified": False, "message": message}, status=status.HTTP_400_BAD_REQUEST)

    @action(detail=True, methods=["post"], permission_classes=[IsAdminRole])
    def approve(self, request, pk=None):
        asset = self.get_object()
        asset.is_verified = True
        asset.verification_method = "ADMIN_APPROVED"
        asset.verified_at = timezone.now()
        asset.save(update_fields=["is_verified", "verification_method", "verified_at"])
        record_audit(
            actor=request.user,
            action="asset.admin_approve",
            resource_type="asset",
            resource_id=str(asset.id),
            request=request,
        )
        return Response({"verified": True, "asset": AssetSerializer(asset).data})
