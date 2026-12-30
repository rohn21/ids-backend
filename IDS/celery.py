import os

from celery import Celery
from celery.schedules import crontab

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "IDS.settings")

app = Celery("IDS")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()

app.conf.beat_schedule = {
    "sync-open-source-threat-feeds-hourly": {
        "task": "threat_intel.tasks.sync_all_feeds",
        "schedule": crontab(minute=0),
    },
}
