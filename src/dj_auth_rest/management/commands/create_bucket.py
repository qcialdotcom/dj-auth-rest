"""
dj_auth_rest.management.commands.create_bucket
==============================================

Management command: `uv run python src/manage.py create_bucket`

Creates the local development storage bucket if it does not exist.
"""

from typing import Any

from botocore.exceptions import ClientError
from django.conf import settings
from django.core.files.storage import default_storage
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Create the dev storage bucket if it does not exist (development only)."

    def handle(self, *args: Any, **options: Any) -> None:
        if not settings.DEBUG:
            raise CommandError("create_bucket only runs with DEBUG=True.")

        client = default_storage.connection.meta.client
        bucket = default_storage.bucket_name

        try:
            client.head_bucket(Bucket=bucket)
        except ClientError:
            client.create_bucket(Bucket=bucket)
            self.stdout.write(self.style.SUCCESS(f"Bucket '{bucket}' created."))
            return

        self.stdout.write(
            self.style.WARNING(f"Bucket '{bucket}' already exists. Skipped.")
        )
