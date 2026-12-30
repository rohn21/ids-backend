from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView

from .views import (
    AdminUserListView,
    AuditLogListView,
    ContactusAPIView,
    MeAPIView,
    ProfileDetailAPIView,
    ProfileRestoreAPIView,
    UserCreateAPIView,
    UserLoginView,
    UserLogoutView,
)

app_name = "accounts"

urlpatterns = [
    path("register/", UserCreateAPIView.as_view(), name="rest_register"),
    path("login/", UserLoginView.as_view(), name="rest_login"),
    path("logout/", UserLogoutView.as_view(), name="rest_logout"),
    path("token/refresh/", TokenRefreshView.as_view(), name="token_refresh"),
    path("me/", MeAPIView.as_view(), name="me"),
    path("user/profile/", ProfileDetailAPIView.as_view(), name="user_profile"),
    path("user/<int:pk>/profile/restore/", ProfileRestoreAPIView.as_view(), name="user_profile_restore"),
    path("contact-us/", ContactusAPIView.as_view(), name="contact_us"),
    path("audit-logs/", AuditLogListView.as_view(), name="audit_logs"),
    path("users/", AdminUserListView.as_view(), name="admin_users"),
]
