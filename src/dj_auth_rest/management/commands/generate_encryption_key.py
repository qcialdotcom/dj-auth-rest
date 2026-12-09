"""
dj_auth_rest.management.commands.generate_encryption_key
========================================================

Management command: `uv run python src/manage.py generate_encryption_key`
"""

from typing import Any

from cryptography.fernet import Fernet
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Generate a new Fernet encryption key."

    # Skip system checks so this runs even when ENCRYPTION_KEY is missing/invalid.
    requires_system_checks = []  # noqa: RUF012

    def handle(self, *args: Any, **options: Any) -> None:
        key = Fernet.generate_key().decode()

        self.stdout.write(self.style.SUCCESS("Generated a new encryption key:"))
        self.stdout.write(key)
        self.stdout.write(
            self.style.WARNING(
                "Hint: store this key in a secret manager or environment variable. "
                "Never commit it to version control."
            )
        )
