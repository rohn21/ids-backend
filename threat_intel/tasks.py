from celery import shared_task

from .feeds import sync_all_open_source_feeds


@shared_task(name="threat_intel.tasks.sync_all_feeds")
def sync_all_feeds() -> dict:
    runs = sync_all_open_source_feeds()
    return {
        run.source: {
            "status": run.status,
            "records_ingested": run.records_ingested,
            "error": run.error_message,
        }
        for run in runs
    }
