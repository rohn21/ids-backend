from django.contrib import admin

from .models import FeedSyncRun, ThreatIndicator

admin.site.register(ThreatIndicator)
admin.site.register(FeedSyncRun)
