from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers

from .models import AuditLog, ContactUs, Profile

User = get_user_model()


class CustomUserSerializer(serializers.ModelSerializer):
    confirm_password = serializers.CharField(
        style={"input_type": "password"}, source="password2", write_only=True
    )

    class Meta:
        model = User
        fields = ["username", "email", "mobile_number", "password", "confirm_password"]
        extra_kwargs = {"password": {"write_only": True}}

    def validate(self, attrs):
        password = attrs.get("password")
        confirm_password = attrs.pop("password2", None)
        if not password or not confirm_password:
            raise serializers.ValidationError({"confirm_password": "Confirm password is required."})
        if password != confirm_password:
            raise serializers.ValidationError({"confirm_password": "Passwords do not match."})
        validate_password(password)
        return attrs

    def create(self, validated_data):
        password = validated_data.pop("password")
        user = User.objects.create_user(password=password, **validated_data)
        Profile.objects.get_or_create(user=user)
        return user


class LoginSerializer(serializers.Serializer):
    username = serializers.CharField()
    password = serializers.CharField(write_only=True, style={"input_type": "password"})

    def validate(self, attrs):
        identifier = attrs.get("username", "").strip()
        password = attrs.get("password", "")

        # Allow login by username OR email
        lookup_username = identifier
        if "@" in identifier:
            matched = User.objects.filter(email__iexact=identifier).first()
            if matched:
                lookup_username = matched.username

        user = authenticate(username=lookup_username, password=password)
        if user is None or user.is_deleted or not user.is_active:
            raise serializers.ValidationError({"detail": "Invalid credentials or inactive account."})
        attrs["user"] = user
        return attrs


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = [
            "id",
            "email",
            "username",
            "mobile_number",
            "role",
            "is_active",
            "created_at",
        ]
        read_only_fields = ["id", "email", "role", "is_active", "created_at"]
        extra_kwargs = {"mobile_number": {"required": False}}


class UserDetailsSerializer(serializers.ModelSerializer):
    user = UserSerializer(required=False)
    is_email_verified = serializers.ReadOnlyField(source="user.is_email_verified")

    class Meta:
        model = Profile
        fields = ["id", "profile_pic", "user", "is_email_verified"]

    def update(self, instance, validated_data):
        user_data = validated_data.pop("user", {})
        instance = super().update(instance, validated_data)
        if user_data:
            user = instance.user
            user.mobile_number = user_data.get("mobile_number", user.mobile_number)
            user.username = user_data.get("username", user.username)
            user.save()
        return instance


class ContactUsSerializer(serializers.ModelSerializer):
    class Meta:
        model = ContactUs
        fields = ["id", "first_name", "last_name", "email", "mobile_number", "message", "timestamp"]
        read_only_fields = ["id", "timestamp"]


class AuditLogSerializer(serializers.ModelSerializer):
    actor_username = serializers.CharField(source="actor.username", read_only=True, default=None)

    class Meta:
        model = AuditLog
        fields = [
            "id",
            "actor",
            "actor_username",
            "action",
            "resource_type",
            "resource_id",
            "metadata",
            "ip_address",
            "created_at",
        ]
        read_only_fields = fields
