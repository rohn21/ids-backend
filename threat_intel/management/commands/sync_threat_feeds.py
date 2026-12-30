from django.core.management.base import BaseCommand

from threat_intel.feeds import seed_baseline_indicators, sync_all_open_source_feeds


class Command(BaseCommand):
    help = "Sync free open-source threat intelligence feeds (URLhaus, OpenPhish, ThreatFox, CISA KEV)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--baseline-only",
            action="store_true",
            help="Seed only built-in offline baseline indicators.",
        )

    def handle(self, *args, **options):
        if options["baseline_only"]:
            count = seed_baseline_indicators()
            self.stdout.write(self.style.SUCCESS(f"Seeded {count} baseline indicators."))
            return

        runs = sync_all_open_source_feeds()
        for run in runs:
            style = self.style.SUCCESS if run.status == "COMPLETED" else self.style.WARNING
            self.stdout.write(
                style(f"[{run.source}] {run.status} - {run.records_ingested} records ({run.error_message})")
            )
