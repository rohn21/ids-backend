from django.contrib import admin

from .models import Finding, ScanJob

admin.site.register(ScanJob)
admin.site.register(Finding)
