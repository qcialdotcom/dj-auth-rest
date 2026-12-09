"""
dj_auth_rest.management.commands.delete_expired_users
=====================================================

Management command: `uv run python src/manage.py delete_expired_users`
Management command: `uv run python src/manage.py delete_expired_users --batch-size 500`

Permanently deletes soft-deleted users whose recovery period is over.
Users are deleted in batches so a large table does not fill up memory.
"""

from datetime import timedelta
from typing import Any

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand
from django.utils import timezone

from ...configs import settings


class Command(BaseCommand):
    help = "Permanently delete soft-deleted users whose recovery period is over."

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            "--batch-size",
            type=int,
            default=1000,
            help="Number of users to delete per batch (default: 1000).",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        batch_size = options["batch_size"]
        user_model = get_user_model()

        cutoff = timezone.now() - timedelta(
            days=settings.MODEL.USER.ACCOUNT_DELETION_RETENTION_DAYS
        )

        total_deleted = 0

        while True:
            pks = list(
                user_model._default_manager.filter(
                    is_deleted=True,
                    deleted_at__isnull=False,
                    deleted_at__lt=cutoff,
                ).values_list("pk", flat=True)[:batch_size]
            )

            if not pks:
                break

            user_model._default_manager.filter(pk__in=pks).delete()
            total_deleted += len(pks)

            self.stdout.write(f"Deleted {total_deleted} users so far...")

        self.stdout.write(
            self.style.SUCCESS(f"Done. Permanently deleted {total_deleted} users.")
        )
