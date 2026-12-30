from rest_framework.permissions import SAFE_METHODS, BasePermission


class IsAdminRole(BasePermission):
    message = "Administrator privileges are required."

    def has_permission(self, request, view):
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and (user.is_staff or user.is_superuser or getattr(user, "role", None) == "admin")
        )


class IsAdminOrReadonly(BasePermission):
    message = "Administrator privileges are required for write operations."

    def has_permission(self, request, view):
        if request.user and request.user.is_authenticated and (
            request.user.is_staff or getattr(request.user, "role", None) == "admin"
        ):
            return True
        return request.method in SAFE_METHODS


class IsOwnerOrAdmin(BasePermission):
    message = "You do not have permission to access this resource."

    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated)

    def has_object_permission(self, request, view, obj):
        user = request.user
        if user.is_staff or user.is_superuser or getattr(user, "role", None) == "admin":
            return True
        owner = getattr(obj, "owner", None) or getattr(obj, "user", None)
        return owner == user


# Alias kept for backward compatibility
IsOwnerOrReadonly = IsOwnerOrAdmin
