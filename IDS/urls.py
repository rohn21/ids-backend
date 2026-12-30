from django.conf import settings
from django.conf.urls.static import static
from django.contrib import admin
from django.http import JsonResponse
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularRedocView, SpectacularSwaggerView


def health_view(_request):
    return JsonResponse({"status": "ok", "service": "ids-security-platform", "version": "1.0.0"})


urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/health/", health_view, name="health"),
    # OpenAPI 3.1 Docs
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/", SpectacularSwaggerView.as_view(url_name="schema"), name="swagger-ui"),
    path("api/redoc/", SpectacularRedocView.as_view(url_name="schema"), name="redoc"),
    # Core APIs
    path("api/auth/", include("accounts.urls")),
    path("api/assets/", include("assets.urls")),
    path("api/threat-intel/", include("threat_intel.urls")),
    path("api/", include("scans.urls")),
    path("api/ai/", include("ai_copilot.urls")),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
