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
