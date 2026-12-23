"""
dj_auth_rest.admin
==================

Admin classes for the dj_auth_rest app.

DjAuthRestUserAdmin is a base class. If your project has its own user
model that inherits from DjAuthRestUser, inherit this class and register
it for your model.
"""

import json
from collections.abc import Callable
from typing import Any

from django.contrib import admin, messages
from django.db.models import Count, Exists, OuterRef, QuerySet
from django.http import HttpRequest
from django.shortcuts import render
from django.utils.html import format_html
from rest_framework.exceptions import ValidationError

from .configs import settings
from .forms import DjAuthRestUserAdminForm
from .models import (
    BackupCode,
    DjAuthRestUser,
    EmailOtp,
    PendingEmailChange,
    SocialAccountLinked,
    Totp,
    TwoFactorAuth,
    TwoFactorAuthType,
    WebAuthnCredential,
)

PAGE_SIZE = 25


def register_if(model: type, show: bool) -> Callable:
    """Register the admin class for the model only when show is True."""

    def decorator(admin_class: type) -> type:
        if show:
            admin.site.register(model, admin_class)
        return admin_class

    return decorator


def register_user_admin(admin_class: type) -> type:
    """
    Register DjAuthRestUser with the decorated admin class.

    Skipped when the user model is abstract or ADMIN.SHOW.USER is False.
    """
    if not settings.MODEL.USER.ABSTRACT and settings.ADMIN.SHOW.USER:
        admin.site.register(DjAuthRestUser, admin_class)
    return admin_class


@register_user_admin
class DjAuthRestUserAdmin(admin.ModelAdmin):
    """
    Base admin for the user model. Inherit it in your own project.

    Example:
    >>>    from django.contrib import admin
    >>>    from dj_auth_rest.admin import DjAuthRestUserAdmin
    >>>    from myapp.models import MyUser

    >>>    @admin.register(MyUser)
    >>>    class MyUserAdmin(DjAuthRestUserAdmin):
    >>>        pass
    """

    form = DjAuthRestUserAdminForm
    list_display = (
        "email",
        "is_active",
        "is_email_verified",
        "is_banned",
        "is_deleted",
        "is_staff",
        "date_joined",
    )
    list_filter = (
        "is_active",
        "is_email_verified",
        "is_banned",
        "is_deleted",
        "is_staff",
        "is_superuser",
        "date_joined",
    )
    search_fields = ("email", "username", "first_name", "last_name")
    ordering = ("-date_joined",)
    list_per_page = PAGE_SIZE
    show_full_result_count = False
    filter_horizontal = ("groups", "user_permissions")

    readonly_fields = (
        "password",
        "is_active",
        "is_email_verified",
        "is_banned",
        "is_deleted",
        "deleted_at",
        "last_login",
        "date_joined",
        "dp_preview",
    )

    # Layout of the form when editing an existing user
    fieldsets = (
        (None, {"fields": ("email", "username", "password")}),
        ("Personal info", {"fields": ("first_name", "last_name")}),
        ("Profile picture", {"fields": ("dp_preview", "dp", "is_dp_private")}),
        (
            "Status",
            {
                "fields": (
                    "is_active",
                    "is_email_verified",
                    "is_banned",
                    "is_deleted",
                    "deleted_at",
                )
            },
        ),
        (
            "Permissions",
            {"fields": ("is_staff", "is_superuser", "groups", "user_permissions")},
        ),
        ("Important dates", {"fields": ("last_login", "date_joined")}),
    )

    # Simpler form used when creating a new user
    add_fieldsets = (
        (None, {"fields": ("email", "username")}),
        ("Personal info", {"fields": ("first_name", "last_name")}),
        ("Permissions", {"fields": ("is_active", "is_staff", "is_superuser")}),
    )

    actions = (
        "verify_emails",
        "unban_users",
        "soft_delete_users",
        "restore_users",
        "ban_users",
        "hard_delete_users",
        "force_delete_users",
    )

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.display(description="Current picture")
    def dp_preview(self, obj: DjAuthRestUser) -> str:
        """Show the user's profile picture as a small image."""
        if not obj.dp:
            return "-"
        return format_html(
            '<img src="{}" style="max-height:150px;max-width:150px;border-radius:8px;" />',
            obj.dp.url,
        )

    def get_readonly_fields(
        self, request: HttpRequest, obj: DjAuthRestUser | None = None
    ) -> Any:
        """
        Make is_staff and is_superuser read-only when an admin views their own account.

        This stops an admin from removing their own access.
        """
        readonly = super().get_readonly_fields(request, obj)
        if obj is not None and obj.pk == request.user.pk:
            return (*readonly, "is_staff", "is_superuser")
        return readonly

    def get_fieldsets(
        self, request: HttpRequest, obj: DjAuthRestUser | None = None
    ) -> Any:
        """
        Choose which form layout to show.

        If obj is None, the admin is creating a new user, so show the simple add form.
        Otherwise, show the full edit form.

        For a superuser, groups and user permissions are hidden, because a superuser already has every permission.
        """
        if obj is None:
            return self.add_fieldsets

        fieldsets = super().get_fieldsets(request, obj)
        if not obj.is_superuser:
            return fieldsets

        return tuple(
            (
                name,
                {
                    **options,
                    "fields": tuple(
                        field
                        for field in options["fields"]
                        if field not in ("groups", "user_permissions")
                    ),
                },
            )
            for name, options in fieldsets
        )

    def save_model(
        self,
        request: HttpRequest,
        obj: DjAuthRestUser,
        form: Any,
        change: bool,
    ) -> None:
        """
        Save the user from the admin form.

        New users get an unusable password, so nobody can log in with an empty password.
        They must set a real password another way, such as by email.
        """
        if not change:
            obj.set_unusable_password()
        super().save_model(request, obj, form, change)

    @staticmethod
    def _others(request: HttpRequest, queryset: QuerySet) -> QuerySet:
        """
        Remove the current admin from the selected users.

        This stops an admin from banning, deactivating, or deleting their own account.
        """
        return queryset.exclude(pk=request.user.pk)

    def _apply(
        self,
        request: HttpRequest,
        queryset: QuerySet,
        change: Callable[[DjAuthRestUser], None],
        done_text: str,
    ) -> None:
        """
        Run one change on each selected user.

        If a user fails with a ValidationError, show a warning and skip that user.
        At the end, show one success message with how many users were changed.
        """
        done = 0
        for user in queryset:
            try:
                change(user)
            except ValidationError as error:
                self.message_user(
                    request,
                    f"{user.email}: {error.detail['detail']}",
                    messages.WARNING,
                )
            else:
                done += 1

        if done:
            self.message_user(request, f"{done} user(s) {done_text}.", messages.SUCCESS)

    def has_verify_emails_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_verify_emails"
        )

    @admin.action(
        permissions=["verify_emails"],
        description="Mark email as verified for selected users",
    )
    def verify_emails(self, request: HttpRequest, queryset: QuerySet) -> None:
        self._apply(
            request, queryset, lambda user: user.mark_email_verified(), "email verified"
        )

    def has_unban_users_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(f"{self.opts.app_label}.admin_action_unban_users")

    @admin.action(
        permissions=["unban_users"],
        description="Unban selected users",
    )
    def unban_users(self, request: HttpRequest, queryset: QuerySet) -> None:
        self._apply(request, queryset, lambda user: user.unban(), "unbanned")

    def has_soft_delete_users_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_soft_delete_users"
        )

    @admin.action(
        permissions=["soft_delete_users"],
        description="Soft delete selected users",
    )
    def soft_delete_users(self, request: HttpRequest, queryset: QuerySet) -> None:
        self._apply(
            request,
            self._others(request, queryset),
            lambda user: user.mark_as_delete(),
            "marked as deleted",
        )

    def has_restore_users_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_restore_users"
        )

    @admin.action(
        permissions=["restore_users"],
        description="Restore selected deleted users",
    )
    def restore_users(self, request: HttpRequest, queryset: QuerySet) -> None:
        self._apply(
            request,
            queryset,
            lambda user: user.restore(),
            "restored",
        )

    def has_ban_users_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(f"{self.opts.app_label}.admin_action_ban_users")

    @admin.action(
        permissions=["ban_users"],
        description="Ban selected users",
    )
    def ban_users(self, request: HttpRequest, queryset: QuerySet) -> None:
        self._apply(
            request,
            self._others(request, queryset),
            lambda user: user.ban(),
            "banned",
        )

    def has_hard_delete_users_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_hard_delete_users"
        )

    @admin.action(
        permissions=["hard_delete_users"],
        description="Permanently delete selected users (after recovery period)",
    )
    def hard_delete_users(self, request: HttpRequest, queryset: QuerySet) -> None:
        self._apply(
            request,
            self._others(request, queryset),
            lambda user: user.hard_delete(),
            "permanently deleted",
        )

    def has_force_delete_users_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_force_delete_users"
        )

    @admin.action(
        permissions=["force_delete_users"],
        description="Force delete selected users (use with caution)",
    )
    def force_delete_users(self, request: HttpRequest, queryset: QuerySet) -> None:
        """
        Ask the admin to confirm before force deleting users.

        The first click shows a confirmation page with the user list.
        Users are deleted only after the admin clicks the confirm button,
        which sends the form back with a "confirm" value.
        """
        if request.POST.get("confirm") != "yes":
            return render(
                request,
                "dj_auth_rest/admin/force_delete_user_confirmation.html",
                {
                    "users": self._others(request, queryset),
                    "action_name": "force_delete_users",
                    "opts": self.model._meta,
                    "title": "Confirm force delete",
                },
            )

        self._apply(
            request,
            self._others(request, queryset),
            lambda user: user.delete(),
            "force deleted",
        )


@register_if(Totp, settings.ADMIN.SHOW.TOTP)
class TotpAdmin(admin.ModelAdmin):
    list_display = ("user", "backup_codes_count", "created_at")
    search_fields = ("user__email", "user__username")
    readonly_fields = ("user", "created_at")
    fields = ("user", "created_at")
    list_per_page = PAGE_SIZE
    show_full_result_count = False
    actions = ("disable_authenticator_app", "force_delete_totp")

    def get_queryset(self, request: HttpRequest) -> QuerySet:
        return (
            super()
            .get_queryset(request)
            .select_related("user")
            .annotate(codes_count=Count("backup_codes"))
        )

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(
        self, request: HttpRequest, obj: Totp | None = None
    ) -> bool:
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.display(description="Backup codes", ordering="codes_count")
    def backup_codes_count(self, obj: Totp) -> int:
        return obj.codes_count

    def has_disable_authenticator_app_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_disable_authenticator_app"
        )

    @admin.action(
        permissions=["disable_authenticator_app"],
        description="Disable authenticator app for selected users",
    )
    def disable_authenticator_app(
        self, request: HttpRequest, queryset: QuerySet
    ) -> None:
        done = 0
        for totp in queryset.select_related("user"):
            try:
                Totp.disable_totp(totp.user)
            except ValidationError as error:
                self.message_user(
                    request, error.detail["detail"], messages.WARNING
                )
            else:
                done += 1

        if done:
            self.message_user(
                request, f"{done} authenticator app(s) disabled.", messages.SUCCESS
            )

    def has_force_delete_totp_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_force_delete_totp"
        )

    @admin.action(
        permissions=["force_delete_totp"],
        description="Force delete selected authenticator apps (use with caution)",
    )
    def force_delete_totp(self, request: HttpRequest, queryset: QuerySet):
        """
        Ask for confirmation, then delete the selected authenticator apps.

        Backup codes are removed with them. Each user's default 2FA method
        goes back to email, the same as the normal disable action.
        """
        selected = queryset.exclude(user=request.user).select_related("user")

        if request.POST.get("confirm") != "yes":
            return render(
                request,
                "dj_auth_rest/admin/force_delete_totp_confirmation.html",
                {
                    "totps": selected,
                    "opts": self.model._meta,
                    "title": "Confirm force delete",
                },
            )

        done = 0
        for totp in selected:
            TwoFactorAuth.objects.filter(
                user=totp.user, default_method=TwoFactorAuthType.TOTP
            ).update(default_method=TwoFactorAuthType.EMAIL)
            totp.delete()
            done += 1

        if done:
            self.message_user(
                request, f"{done} authenticator app(s) force deleted.", messages.SUCCESS
            )


@register_if(BackupCode, settings.ADMIN.SHOW.BACKUP_CODE)
class BackupCodeAdmin(admin.ModelAdmin):
    list_display = ("user_email", "is_used", "created_at")
    list_filter = ("is_used", "created_at")
    search_fields = ("totp__user__email",)
    date_hierarchy = "created_at"
    list_per_page = PAGE_SIZE
    show_full_result_count = False
    readonly_fields = ("totp", "code", "is_used", "created_at")
    actions = ("force_delete_backup_codes",)

    def get_queryset(self, request: HttpRequest) -> QuerySet:
        return super().get_queryset(request).select_related("totp__user")

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(
        self, request: HttpRequest, obj: BackupCode | None = None
    ) -> bool:
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.display(description="User", ordering="totp__user__email")
    def user_email(self, obj: BackupCode) -> str:
        return obj.totp.user.email

    def has_force_delete_backup_codes_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_force_delete_backup_codes"
        )

    @admin.action(
        permissions=["force_delete_backup_codes"],
        description="Force delete selected backup codes (use with caution)",
    )
    def force_delete_backup_codes(self, request: HttpRequest, queryset: QuerySet):
        """
        Ask for confirmation, then delete the selected backup codes.

        The admin's own backup codes are skipped.
        """
        selected = queryset.exclude(totp__user=request.user).select_related(
            "totp__user"
        )

        if request.POST.get("confirm") != "yes":
            return render(
                request,
                "dj_auth_rest/admin/force_delete_backupcode_confirmation.html",
                {
                    "items": selected,
                    "opts": self.model._meta,
                    "title": "Confirm force delete",
                },
            )

        done = 0
        for item in selected:
            item.delete()
            done += 1

        if done:
            self.message_user(
                request, f"{done} backup code(s) force deleted.", messages.SUCCESS
            )


@register_if(PendingEmailChange, settings.ADMIN.SHOW.PENDING_EMAIL_CHANGE)
class PendingEmailChangeAdmin(admin.ModelAdmin):
    list_display = ("user", "new_email", "created_at")
    search_fields = ("user__email", "new_email")
    date_hierarchy = "created_at"
    raw_id_fields = ("user",)
    readonly_fields = ("user", "new_email", "created_at")
    fields = ("user", "new_email", "created_at")
    list_per_page = PAGE_SIZE
    show_full_result_count = False
    actions = ("force_delete_pending_email_changes",)

    def get_queryset(self, request: HttpRequest) -> QuerySet:
        return super().get_queryset(request).select_related("user")

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(
        self, request: HttpRequest, obj: PendingEmailChange | None = None
    ) -> bool:
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def has_force_delete_pending_email_changes_permission(
        self, request: HttpRequest
    ) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_force_delete_pending_email_changes"
        )

    @admin.action(
        permissions=["force_delete_pending_email_changes"],
        description="Force delete selected pending email changes (use with caution)",
    )
    def force_delete_pending_email_changes(
        self, request: HttpRequest, queryset: QuerySet
    ):
        """
        Ask for confirmation, then delete the selected pending email changes.

        The admin's own pending change is skipped.
        """
        selected = queryset.exclude(user=request.user).select_related("user")

        if request.POST.get("confirm") != "yes":
            return render(
                request,
                "dj_auth_rest/admin/force_delete_pendingemailchange_confirmation.html",
                {
                    "items": selected,
                    "opts": self.model._meta,
                    "title": "Confirm force delete",
                },
            )

        done = 0
        for item in selected:
            item.delete()
            done += 1

        if done:
            self.message_user(
                request,
                f"{done} pending email change(s) force deleted.",
                messages.SUCCESS,
            )


@register_if(EmailOtp, settings.ADMIN.SHOW.EMAIL_OTP)
class EmailOtpAdmin(admin.ModelAdmin):
    list_display = (
        "user",
        "purpose",
        "is_used",
        "attempts",
        "expired_flag",
        "created_at",
    )
    list_filter = ("purpose", "is_used", "created_at")
    search_fields = ("user__email",)
    date_hierarchy = "created_at"
    readonly_fields = ("user", "purpose", "code", "is_used", "attempts", "created_at")
    list_per_page = PAGE_SIZE
    show_full_result_count = False
    actions = ("mark_as_used", "force_delete_email_otps")

    def get_queryset(self, request: HttpRequest) -> QuerySet:
        return super().get_queryset(request).select_related("user")

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(
        self, request: HttpRequest, obj: EmailOtp | None = None
    ) -> bool:
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.display(boolean=True, description="Expired")
    def expired_flag(self, obj: EmailOtp) -> bool:
        return obj.is_expired

    def has_mark_as_used_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(f"{self.opts.app_label}.admin_action_mark_as_used")

    @admin.action(
        permissions=["mark_as_used"],
        description="Mark selected codes as used",
    )
    def mark_as_used(self, request: HttpRequest, queryset: QuerySet) -> None:
        updated = queryset.update(is_used=True)
        self.message_user(
            request, f"{updated} code(s) marked as used.", messages.SUCCESS
        )

    def has_force_delete_email_otps_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_force_delete_email_otps"
        )

    @admin.action(
        permissions=["force_delete_email_otps"],
        description="Force delete selected email OTPs (use with caution)",
    )
    def force_delete_email_otps(self, request: HttpRequest, queryset: QuerySet):
        """
        Ask for confirmation, then delete the selected email OTP records.

        The admin's own OTP records are skipped.
        """
        selected = queryset.exclude(user=request.user).select_related("user")

        if request.POST.get("confirm") != "yes":
            return render(
                request,
                "dj_auth_rest/admin/force_delete_emailotp_confirmation.html",
                {
                    "items": selected,
                    "opts": self.model._meta,
                    "title": "Confirm force delete",
                },
            )

        done = 0
        for item in selected:
            item.delete()
            done += 1

        if done:
            self.message_user(
                request, f"{done} email OTP(s) force deleted.", messages.SUCCESS
            )


@register_if(TwoFactorAuth, settings.ADMIN.SHOW.TWO_FACTOR_AUTH)
class TwoFactorAuthAdmin(admin.ModelAdmin):
    list_display = (
        "user",
        "is_enabled",
        "default_method",
        "totp_enabled_flag",
        "created_at",
    )
    list_filter = ("is_enabled", "default_method", "created_at")
    search_fields = ("user__email",)
    date_hierarchy = "created_at"
    raw_id_fields = ("user",)
    readonly_fields = ("created_at", "user", "is_enabled", "default_method")
    list_per_page = PAGE_SIZE
    show_full_result_count = False
    actions = (
        "enable_two_factor",
        "disable_two_factor",
        "force_delete_two_factor",
    )

    def get_queryset(self, request: HttpRequest) -> QuerySet:
        has_codes = BackupCode.objects.filter(totp__user=OuterRef("user"))
        return (
            super()
            .get_queryset(request)
            .select_related("user")
            .annotate(totp_enabled=Exists(has_codes))
        )

    def has_add_permission(
        self, request: HttpRequest, obj: TwoFactorAuth | None = None
    ) -> bool:
        return False

    def has_change_permission(
        self, request: HttpRequest, obj: TwoFactorAuth | None = None
    ) -> bool:
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.display(
        boolean=True, description="Authenticator app", ordering="totp_enabled"
    )
    def totp_enabled_flag(self, obj: TwoFactorAuth) -> bool:
        return obj.totp_enabled

    def has_enable_two_factor_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_enable_two_factor"
        )

    @admin.action(
        permissions=["enable_two_factor"],
        description="Enable two-factor auth for selected users",
    )
    def enable_two_factor(self, request: HttpRequest, queryset: QuerySet) -> None:
        updated = queryset.update(is_enabled=True)
        self.message_user(request, f"{updated} user(s) updated.", messages.SUCCESS)

    def has_disable_two_factor_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_disable_two_factor"
        )

    @admin.action(
        permissions=["disable_two_factor"],
        description="Disable two-factor auth for selected users",
    )
    def disable_two_factor(self, request: HttpRequest, queryset: QuerySet) -> None:
        updated = queryset.update(is_enabled=False)
        self.message_user(request, f"{updated} user(s) updated.", messages.SUCCESS)

    def has_force_delete_two_factor_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_force_delete_two_factor"
        )

    @admin.action(
        permissions=["force_delete_two_factor"],
        description="Force delete selected two-factor settings (use with caution)",
    )
    def force_delete_two_factor(self, request: HttpRequest, queryset: QuerySet):
        """
        Ask for confirmation, then delete the selected two-factor settings.

        The admin's own settings are skipped.
        """
        selected = queryset.exclude(user=request.user).select_related("user")

        if request.POST.get("confirm") != "yes":
            return render(
                request,
                "dj_auth_rest/admin/force_delete_twofactorauth_confirmation.html",
                {
                    "items": selected,
                    "opts": self.model._meta,
                    "title": "Confirm force delete",
                },
            )

        done = 0
        for item in selected:
            item.delete()
            done += 1

        if done:
            self.message_user(
                request,
                f"{done} two-factor setting(s) force deleted.",
                messages.SUCCESS,
            )


@register_if(SocialAccountLinked, settings.ADMIN.SHOW.SOCIAL_ACCOUNT_LINKED)
class SocialAccountLinkedAdmin(admin.ModelAdmin):
    list_display = (
        "user",
        "provider",
        "email_linked",
        "is_email_verified_by_provider",
        "linked_at",
        "last_login_at",
    )
    list_filter = (
        "provider",
        "is_email_verified_by_provider",
        "linked_at",
        "last_login_at",
    )
    search_fields = ("user__email", "email_linked", "provider_user_id")
    date_hierarchy = "linked_at"
    raw_id_fields = ("user",)
    fields = (
        "user",
        "provider",
        "provider_user_id",
        "email_linked",
        "is_email_verified_by_provider",
        "extra_data_pretty",
        "linked_at",
        "last_login_at",
    )
    readonly_fields = (
        "user",
        "provider",
        "provider_user_id",
        "email_linked",
        "is_email_verified_by_provider",
        "extra_data_pretty",
        "linked_at",
        "last_login_at",
    )
    list_per_page = PAGE_SIZE
    show_full_result_count = False
    actions = ("force_delete_social_accounts",)

    def get_queryset(self, request: HttpRequest) -> QuerySet:
        return super().get_queryset(request).select_related("user")

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(
        self, request: HttpRequest, obj: SocialAccountLinked | None = None
    ) -> bool:
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.display(description="Extra data")
    def extra_data_pretty(self, obj: SocialAccountLinked) -> str:
        """Show the provider's raw profile data as readable, escaped JSON."""
        if not obj.extra_data:
            return "-"
        return format_html(
            '<pre style="margin:0;white-space:pre-wrap;">{}</pre>',
            json.dumps(obj.extra_data, indent=2, ensure_ascii=False, default=str),
        )

    def has_force_delete_social_accounts_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_force_delete_social_accounts"
        )

    @admin.action(
        permissions=["force_delete_social_accounts"],
        description="Force delete selected social accounts (use with caution)",
    )
    def force_delete_social_accounts(self, request: HttpRequest, queryset: QuerySet):
        """
        Ask for confirmation, then delete the selected social account links.

        The admin's own social links are skipped.
        """
        selected = queryset.exclude(user=request.user).select_related("user")

        if request.POST.get("confirm") != "yes":
            return render(
                request,
                "dj_auth_rest/admin/force_delete_social_account_confirmation.html",
                {
                    "items": selected,
                    "opts": self.model._meta,
                    "title": "Confirm force delete",
                },
            )

        done = 0
        for item in selected:
            item.delete()
            done += 1

        if done:
            self.message_user(
                request,
                f"{done} social account link(s) force deleted.",
                messages.SUCCESS,
            )


@register_if(WebAuthnCredential, settings.ADMIN.SHOW.WEBAUTHN_CREDENTIAL)
class WebAuthnCredentialAdmin(admin.ModelAdmin):
    list_display = (
        "user",
        "name",
        "discoverable",
        "sign_count",
        "created_at",
        "last_used_at",
    )
    list_filter = ("discoverable", "created_at", "last_used_at")
    search_fields = ("user__email", "name")
    date_hierarchy = "created_at"
    raw_id_fields = ("user",)
    fields = (
        "user",
        "name",
        "discoverable",
        "sign_count",
        "transports",
        "created_at",
        "last_used_at",
    )
    readonly_fields = fields
    list_per_page = PAGE_SIZE
    show_full_result_count = False
    actions = ("force_delete_webauthn_credentials",)

    def get_queryset(self, request: HttpRequest) -> QuerySet:
        return super().get_queryset(request).select_related("user")

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(
        self, request: HttpRequest, obj: WebAuthnCredential | None = None
    ) -> bool:
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def has_force_delete_webauthn_credentials_permission(
        self, request: HttpRequest
    ) -> bool:
        return request.user.has_perm(
            f"{self.opts.app_label}.admin_action_force_delete_webauthn_credentials"
        )

    @admin.action(
        permissions=["force_delete_webauthn_credentials"],
        description="Force delete selected passkeys (use with caution)",
    )
    def force_delete_webauthn_credentials(
        self, request: HttpRequest, queryset: QuerySet
    ):
        """
        Ask for confirmation, then delete the selected passkeys.

        The admin's own passkeys are skipped.
        """
        selected = queryset.exclude(user=request.user).select_related("user")

        if request.POST.get("confirm") != "yes":
            return render(
                request,
                "dj_auth_rest/admin/force_delete_webauthncredential_confirmation.html",
                {
                    "items": selected,
                    "opts": self.model._meta,
                    "title": "Confirm force delete",
                },
            )

        done = 0
        for item in selected:
            item.delete()
            done += 1

        if done:
            self.message_user(
                request, f"{done} passkey(s) force deleted.", messages.SUCCESS
            )
