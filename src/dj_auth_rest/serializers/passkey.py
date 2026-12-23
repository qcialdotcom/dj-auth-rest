"""
dj_auth_rest.serializers.passkey
================================

Passkey serializers for dj_auth_rest.
"""

import json

from django.contrib.auth import get_user_model
from django.contrib.auth.models import update_last_login
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import APIException, ValidationError
from rest_framework_simplejwt.tokens import RefreshToken
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
)

from ..configs import settings
from ..constants import (
    PASSKEY_ALREADY_REGISTERED,
    PASSKEY_AUTHENTICATION_FAILED,
    PASSKEY_INVALID_FORMAT,
    PASSKEY_NOT_CONFIGURED,
    PASSKEY_NOT_FOUND,
    PASSKEY_REGISTRATION_FAILED,
    PASSWORD_INCORRECT,
)
from ..models import WebAuthnCredential
from ..utils.token import (
    TokenPurpose,
    issue_passkey_challenge_token,
    verify_passkey_challenge_token,
)
from .common import (
    SensitiveActionPasswordMixin,
    _challenge_token_field,
    _ensure_current_user_is_unauthenticated,
    _ensure_user_can_log_in,
    _is_password_required,
    _password_field,
)


def _ensure_passkey_is_configured():
    config = settings.PASSKEY

    if not (
        config.PASSKEY_RP_ID and config.PASSKEY_RP_NAME and config.PASSKEY_RP_ORIGINS
    ):
        raise APIException(
            {
                "detail": f"{PASSKEY_NOT_CONFIGURED} - Passkeys are not available right now. Please try another way."
            }
        )


def _verify_password(user, attrs):
    if _is_password_required() and not user.check_password(attrs["password"]):
        raise serializers.ValidationError(
            {
                "detail": f"{PASSWORD_INCORRECT} - The password is wrong. Please try again."
            }
        )


def _get_challenge(token, purpose, user=None):
    try:
        return verify_passkey_challenge_token(token, purpose, user)
    except ValidationError as exc:
        raise serializers.ValidationError(serializers.as_serializer_error(exc))


def _descriptors(user):
    return [
        PublicKeyCredentialDescriptor(id=bytes(credential.credential_id))
        for credential in WebAuthnCredential.objects.filter(user=user)
    ]


class PasskeySerializer(serializers.ModelSerializer):
    credential_id = serializers.SerializerMethodField()

    class Meta:
        model = WebAuthnCredential
        fields = (
            "id",
            "name",
            "credential_id",
            "created_at",
            "last_used_at",
            "transports",
            "discoverable",
        )
        read_only_fields = (
            "id",
            "created_at",
            "last_used_at",
            "transports",
            "discoverable",
        )

    def get_credential_id(self, obj) -> str:
        return bytes_to_base64url(bytes(obj.credential_id))


class PasskeyRegisterBeginSerializer(
    SensitiveActionPasswordMixin, serializers.Serializer
):
    password = _password_field(min_length=None)
    options = serializers.JSONField(read_only=True)
    challenge_token = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_passkey_is_configured()

        user = self.context["request"].user
        _verify_password(user, attrs)

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        user = validated_data["user"]
        config = settings.PASSKEY

        options = generate_registration_options(
            rp_id=config.PASSKEY_RP_ID,
            rp_name=config.PASSKEY_RP_NAME,
            user_name=user.get_username(),
            user_id=str(user.pk).encode(),
            user_display_name=user.get_full_name() or user.get_username(),
            exclude_credentials=_descriptors(user),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
            ),
            timeout=config.PASSKEY_CHALLENGE_TIMEOUT * 1000,
        )

        return {
            "options": json.loads(options_to_json(options)),
            "challenge_token": issue_passkey_challenge_token(
                options.challenge, TokenPurpose.PASSKEY_REGISTER, user
            ),
        }


class PasskeyRegisterCompleteSerializer(serializers.Serializer):
    challenge_token = _challenge_token_field()
    credential = serializers.JSONField(write_only=True)
    name = serializers.CharField(
        write_only=True, required=False, allow_blank=True, max_length=255
    )

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_passkey_is_configured()

        user = self.context["request"].user
        challenge = _get_challenge(
            attrs["challenge_token"], TokenPurpose.PASSKEY_REGISTER, user
        )

        try:
            verification = verify_registration_response(
                credential=attrs["credential"],
                expected_challenge=challenge,
                expected_rp_id=settings.PASSKEY.PASSKEY_RP_ID,
                expected_origin=settings.PASSKEY.PASSKEY_RP_ORIGINS,
            )
        except Exception:  # noqa: BLE001
            raise serializers.ValidationError(
                {
                    "detail": f"{PASSKEY_REGISTRATION_FAILED} - The passkey could not be added. Please try again."
                }
            )

        attrs["user"] = user
        attrs["verification"] = verification
        return attrs

    def create(self, validated_data):
        verification = validated_data["verification"]
        response = validated_data["credential"].get("response", {})

        try:
            with transaction.atomic():
                return WebAuthnCredential.objects.create(
                    user=validated_data["user"],
                    name=validated_data.get("name") or "Passkey",
                    credential_id=verification.credential_id,
                    public_key=verification.credential_public_key,
                    sign_count=verification.sign_count,
                    transports=response.get("transports") or [],
                    discoverable=True,
                )
        except IntegrityError:
            raise serializers.ValidationError(
                {
                    "detail": f"{PASSKEY_ALREADY_REGISTERED} - This passkey is already added."
                }
            )

    def to_representation(self, instance):
        return PasskeySerializer(instance, context=self.context).data


class PasskeyLoginBeginSerializer(serializers.Serializer):
    email = serializers.EmailField(write_only=True, required=False, allow_blank=True)
    username = serializers.CharField(write_only=True, required=False, allow_blank=True)
    options = serializers.JSONField(read_only=True)
    challenge_token = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])
        _ensure_passkey_is_configured()

        return attrs

    def create(self, validated_data):
        config = settings.PASSKEY
        email = validated_data.get("email", "").strip()
        username = validated_data.get("username", "").strip()

        user = None
        if email:
            user = get_user_model().objects.filter(email__iexact=email).first()
        elif username:
            user = get_user_model().objects.filter(username__iexact=username).first()

        # No user means the discoverable credentials flow
        options = generate_authentication_options(
            rp_id=config.PASSKEY_RP_ID,
            allow_credentials=_descriptors(user) if user else None,
            timeout=config.PASSKEY_CHALLENGE_TIMEOUT * 1000,
        )

        return {
            "options": json.loads(options_to_json(options)),
            "challenge_token": issue_passkey_challenge_token(
                options.challenge, TokenPurpose.PASSKEY_LOGIN
            ),
        }


class PasskeyLoginCompleteSerializer(serializers.Serializer):
    challenge_token = _challenge_token_field()
    credential = serializers.JSONField(write_only=True)
    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])
        _ensure_passkey_is_configured()

        challenge = _get_challenge(attrs["challenge_token"], TokenPurpose.PASSKEY_LOGIN)
        credential = attrs["credential"]

        try:
            credential_id = base64url_to_bytes(
                credential.get("rawId") or credential["id"]
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            raise serializers.ValidationError(
                {
                    "detail": f"{PASSKEY_INVALID_FORMAT} - The passkey data is not valid. Please try again."
                }
            )

        passkey = (
            WebAuthnCredential.objects.select_related("user")
            .filter(credential_id=credential_id)
            .first()
        )
        if passkey is None:
            raise serializers.ValidationError(
                {
                    "detail": f"{PASSKEY_NOT_FOUND} - This passkey is not registered. Please try another way."
                }
            )

        try:
            verification = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=settings.PASSKEY.PASSKEY_RP_ID,
                expected_origin=settings.PASSKEY.PASSKEY_RP_ORIGINS,
                credential_public_key=bytes(passkey.public_key),
                credential_current_sign_count=passkey.sign_count,
            )
        except Exception:  # noqa: BLE001
            raise serializers.ValidationError(
                {
                    "detail": f"{PASSKEY_AUTHENTICATION_FAILED} - Passkey sign-in failed. Please try again."
                }
            )

        _ensure_user_can_log_in(passkey.user)

        attrs["passkey"] = passkey
        attrs["sign_count"] = verification.new_sign_count
        return attrs

    def create(self, validated_data):
        passkey = validated_data["passkey"]
        passkey.sign_count = validated_data["sign_count"]
        passkey.last_used_at = timezone.now()
        passkey.save(update_fields=["sign_count", "last_used_at"])

        self.user = passkey.user
        update_last_login(None, self.user)
        refresh = RefreshToken.for_user(self.user)
        return {
            "access_token": str(refresh.access_token),
            "refresh_token": str(refresh),
        }


class PasskeyDeleteSerializer(SensitiveActionPasswordMixin, serializers.Serializer):
    password = _password_field(min_length=None)
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _verify_password(self.context["request"].user, attrs)

        return attrs

    def update(self, instance, validated_data):
        instance.delete()
        return {"message": "Passkey has been deleted."}
