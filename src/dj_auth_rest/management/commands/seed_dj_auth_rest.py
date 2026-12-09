"""
dj_auth_rest.management.commands.seed_dj_auth_rest
===================================================

Private module for the management command to seed dummy
data for development and testing.

Management command: `uv run python src/manage.py seed_dj_auth_rest`
Management command: `uv run python src/manage.py seed_dj_auth_rest --count 50`
"""

from typing import Any

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from ...utils._seed_data import (
    ADMIN_EMAIL,
    DEFAULT_PASSWORD,
    create_admin_user,
    flush_dummy_data,
    seed_dummy_data,
)


class Command(BaseCommand):
    help = "Create dummy users and auth data for development."

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            "--count",
            type=int,
            default=20,
            help="How many dummy users to create (default: 20).",
        )
        parser.add_argument(
            "--flush",
            action="store_true",
            help="Delete old dummy users before seeding.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        if not settings.DEBUG:
            raise CommandError("seed_dj_auth_rest only runs with DEBUG=True.")

        if options["flush"]:
            deleted = flush_dummy_data()
            self.stdout.write(self.style.WARNING(f"Deleted {deleted} dummy user(s)."))

        admin_user = create_admin_user()
        if admin_user:
            self.stdout.write(self.style.SUCCESS(f"Created admin: {ADMIN_EMAIL}"))

        created = seed_dummy_data(options["count"])
        self.stdout.write(self.style.SUCCESS(f"Created {created} dummy user(s)."))

        self.stdout.write(f"Password for all dummy users: {DEFAULT_PASSWORD}")
