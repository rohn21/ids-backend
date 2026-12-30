from django.contrib.auth import get_user_model
from rest_framework import generics, permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

from .models import AuditLog, ContactUs, Profile, record_audit
from .permissions import IsAdminRole, IsOwnerOrAdmin
from .serializers import (
    AuditLogSerializer,
    ContactUsSerializer,
    CustomUserSerializer,
    LoginSerializer,
    UserDetailsSerializer,
    UserSerializer,
)

User = get_user_model()


class UserCreateAPIView(generics.CreateAPIView):
    serializer_class = CustomUserSerializer
    permission_classes = [permissions.AllowAny]

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        record_audit(
            actor=user,
            action="auth.register",
            resource_type="user",
            resource_id=str(user.id),
            request=request,
        )
        return Response(
            {"detail": "User registered successfully", "user": UserSerializer(user).data},
            status=status.HTTP_201_CREATED,
        )


class UserLoginView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.validated_data["user"]
        refresh = RefreshToken.for_user(user)
        record_audit(
            actor=user,
            action="auth.login",
            resource_type="user",
            resource_id=str(user.id),
            request=request,
        )
        return Response(
            {
                "user": UserSerializer(user).data,
                "access_token": str(refresh.access_token),
                "refresh_token": str(refresh),
            },
            status=status.HTTP_200_OK,
        )


class UserLogoutView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        refresh_token = request.data.get("refresh") or request.data.get("refresh_token")
        if refresh_token:
            try:
                token = RefreshToken(refresh_token)
                token.blacklist()
            except TokenError:
                pass
        record_audit(
            actor=request.user,
            action="auth.logout",
            resource_type="user",
            resource_id=str(request.user.id),
            request=request,
        )
        return Response({"detail": "Logged out successfully."}, status=status.HTTP_200_OK)


class MeAPIView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        profile, _ = Profile.objects.get_or_create(user=request.user)
        return Response(UserDetailsSerializer(profile, context={"request": request}).data)


class ProfileDetailAPIView(generics.RetrieveUpdateDestroyAPIView):
    serializer_class = UserDetailsSerializer
    permission_classes = [IsOwnerOrAdmin]

    def get_object(self):
        profile, _ = Profile.objects.get_or_create(user=self.request.user)
        self.check_object_permissions(self.request, profile)
        return profile

    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()
        user = instance.user
        instance.soft_delete()
        user.soft_delete()
        record_audit(
            actor=user,
            action="account.soft_delete",
            resource_type="user",
            resource_id=str(user.id),
            request=request,
        )
        return Response(status=status.HTTP_204_NO_CONTENT)


class ProfileRestoreAPIView(generics.GenericAPIView):
    serializer_class = UserDetailsSerializer
    permission_classes = [IsOwnerOrAdmin]

    def post(self, request, pk):
        try:
            profile = Profile.all_objects.select_related("user").get(pk=pk)
        except Profile.DoesNotExist:
            return Response({"detail": "Profile not found."}, status=status.HTTP_404_NOT_FOUND)

        self.check_object_permissions(request, profile)

        if not profile.is_deleted:
            return Response(
                {"detail": "Profile is not deleted."}, status=status.HTTP_400_BAD_REQUEST
            )

        profile.restore()
        profile.user.restore()
        record_audit(
            actor=request.user,
            action="account.restore",
            resource_type="profile",
            resource_id=str(profile.id),
            request=request,
        )
        return Response(self.get_serializer(profile).data)


class ContactusAPIView(generics.ListCreateAPIView):
    queryset = ContactUs.objects.all()
    serializer_class = ContactUsSerializer

    def get_permissions(self):
        if self.request.method == "POST":
            return [permissions.AllowAny()]
        return [IsAdminRole()]


class AuditLogListView(generics.ListAPIView):
    serializer_class = AuditLogSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        user = self.request.user
        if user.is_staff or user.is_superuser or user.role == "admin":
            return AuditLog.objects.select_related("actor").all()
        return AuditLog.objects.select_related("actor").filter(actor=user)


class AdminUserListView(generics.ListAPIView):
    serializer_class = UserSerializer
    permission_classes = [IsAdminRole]
    queryset = User.objects.all().order_by("-created_at")
