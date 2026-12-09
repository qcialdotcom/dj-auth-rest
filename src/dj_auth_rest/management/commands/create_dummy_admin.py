"""
dj_auth_rest.management.commands.create_dummy_admin
===================================================

Management command: `uv run python src/manage.py create_dummy_admin`

Runs migrations and creates a DUMMY admin account for local development.
"""

from typing import Any

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError

DUMMY_EMAIL = "admin@admin.com"
DUMMY_USERNAME = "admin"
DUMMY_PASSWORD = "admin1234"


class Command(BaseCommand):
    help = "Run migrations and create a dummy admin user (development only)."

    def handle(self, *args: Any, **options: Any) -> None:
        if not settings.DEBUG:
            raise CommandError("create_dummy_admin only runs with DEBUG=True.")

        call_command("migrate", interactive=False)

        user_model = get_user_model()

        if user_model.objects.filter(email=DUMMY_EMAIL).exists():
            self.stdout.write(
                self.style.WARNING(f"User {DUMMY_EMAIL} already exists. Skipped.")
            )
            return

        user_model.objects.create_superuser(
            email=DUMMY_EMAIL,
            username=DUMMY_USERNAME,
            password=DUMMY_PASSWORD,
            is_active=True,
            is_email_verified=True,
        )

        self.stdout.write(self.style.SUCCESS("Dummy admin created."))
