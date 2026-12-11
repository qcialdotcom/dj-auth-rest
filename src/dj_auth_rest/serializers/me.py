"""
dj_auth_rest.serializers.me
===========================

User profile serializers for dj_auth_rest.
"""

import uuid

from botocore.exceptions import ClientError
from django.contrib.auth import get_user_model
from django.core.files.storage import default_storage
from rest_framework import serializers
from rest_framework.exceptions import ValidationError

from ..configs import settings
from ..constants import (
    DP_KEY_INVALID,
    DP_NOT_FOUND,
    DP_NOT_PRIVATE,
    DP_TOO_LARGE,
    DP_TYPE_INVALID,
    USERNAME_TAKEN,
)
from ..validators import validate_username as validate_username_format


def _allowed_dp_types_label():
    types = [
        content_type.split("/")[-1].upper()
        for content_type in settings.MODEL.USER.ALLOWED_DP_TYPES
    ]
    if len(types) == 1:
        return types[0]
    return f"{', '.join(types[:-1])} or {types[-1]}"


def _storage_client():
    return default_storage.connection.meta.client, default_storage.bucket_name


def _dp_url(dp):
    """
    Always return a presigned URL for the DP, even if the storage is set to
    unsigned URLs (querystring_auth=False). The expiry comes from
    DP_QUERYSTRING_EXPIRATION_SECONDS, not from the storage default.
    """
    if not dp:
        return None
    client, bucket = _storage_client()
    return client.generate_presigned_url(
        "get_object",
        Params={"Bucket": bucket, "Key": dp.name},
        ExpiresIn=settings.MODEL.USER.DP_QUERYSTRING_EXPIRATION_SECONDS,
    )


def _force_private(name):
    """
    Make a file in S3 private.

    We call this to be safe. If someone changes the default ACL in STORAGES
    to a public one (for example "public-read"), the file could become public
    by mistake. This function sets it back to private.

    Args:
        name (str): The file key (path) inside the bucket.

    Raises:
        ClientError: If S3 returns an error other than "ACLs not supported".
            Before we raise it, we delete the file, so no file is left
            with the wrong access setting.
    """
    client, bucket = _storage_client()
    try:
        client.put_object_acl(Bucket=bucket, Key=name, ACL="private")
    except ClientError as exc:
        # Some buckets have ACLs turned off ("Bucket owner enforced").
        # In that case S3 refuses ACL calls, but every file is already
        # private. So this error is safe to ignore.
        if exc.response["Error"]["Code"] != "AccessControlListNotSupported":
            # Unknown error: we cannot be sure the file is private.
            # Delete it to be safe, then raise the error again.
            client.delete_object(Bucket=bucket, Key=name)
            raise


class UserProfileSerializer(serializers.Serializer):
    username = serializers.CharField(
        required=False,
        allow_blank=True,
        allow_null=True,
        max_length=150,
        validators=[validate_username_format],
        error_messages={
            "max_length": "Username cannot be longer than {max_length} characters.",
        },
    )
    first_name = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=150,
        error_messages={
            "max_length": "First name cannot be longer than {max_length} characters.",
        },
    )
    last_name = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=150,
        error_messages={
            "max_length": "Last name cannot be longer than {max_length} characters.",
        },
    )
    email = serializers.EmailField(read_only=True)
    is_active = serializers.BooleanField(read_only=True)
    is_email_verified = serializers.BooleanField(read_only=True)
    is_banned = serializers.BooleanField(read_only=True)
    is_staff = serializers.BooleanField(read_only=True)
    is_deleted = serializers.BooleanField(read_only=True)

    dp_url = serializers.SerializerMethodField(read_only=True)
    is_dp_private = serializers.BooleanField()

    def get_dp_url(self, obj) -> str | None:
        return _dp_url(obj.dp)

    def validate_username(self, value):
        if not value:
            return None

        user_model = get_user_model()
        username_taken = user_model._default_manager.filter(username__iexact=value)
        if self.instance is not None:
            username_taken = username_taken.exclude(pk=self.instance.pk)

        if username_taken.exists():
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This username is already taken. Please choose a different one.",
                        "developer_message": f"{USERNAME_TAKEN}: Ask the user to enter a different username.",
                    }
                }
            )
        return value

    def update(self, instance, validated_data):
        if not validated_data:
            return instance

        for field, value in validated_data.items():
            setattr(instance, field, value)

        try:
            instance.save(update_fields=list(validated_data))
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        return instance


class DpServerUploadSerializer(serializers.Serializer):
    dp = serializers.ImageField(
        write_only=True,
        allow_empty_file=False,
        error_messages={
            "required": "Please choose an image to upload.",
            "empty": "The uploaded file is empty.",
            "invalid_image": f"Please upload a valid image ({_allowed_dp_types_label()}).",
        },
    )
    dp_url = serializers.SerializerMethodField(read_only=True)

    def get_dp_url(self, obj) -> str | None:
        return _dp_url(obj.dp)

    def validate_dp(self, value):
        if value.content_type not in settings.MODEL.USER.ALLOWED_DP_TYPES:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"Please upload a {_allowed_dp_types_label()} image.",
                        "developer_message": f"{DP_TYPE_INVALID}: Ask the user to choose an image in an allowed format.",
                    }
                }
            )

        max_size = settings.MODEL.USER.MAX_DP_SIZE_BYTES
        if value.size > max_size:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"Image cannot be larger than {max_size / (1024 * 1024):g} MB.",
                        "developer_message": f"{DP_TOO_LARGE}: Ask the user to choose a smaller image.",
                    }
                }
            )
        return value

    def update(self, instance, validated_data):
        old_name = instance.dp.name if instance.dp else None

        instance.dp = validated_data["dp"]
        try:
            instance.save(update_fields=["dp"])
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        try:
            _force_private(instance.dp.name)
        except ClientError:
            instance.dp = old_name or None
            instance.save(update_fields=["dp"])
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "We could not save your image. Please try again.",
                        "developer_message": f"{DP_NOT_PRIVATE}: Could not make the image private. Try again.",
                    }
                }
            )

        # Remove the previous image from storage
        if old_name and old_name != instance.dp.name:
            instance.dp.storage.delete(old_name)

        return instance


def _image_type(header):
    if header.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image/webp"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if header.startswith(b"BM"):
        return "image/bmp"
    if header.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if header.startswith(b"\x00\x00\x01\x00"):
        return "image/x-icon"
    if header[4:8] == b"ftyp":
        if header[8:12] in (b"avif", b"avis"):
            return "image/avif"
        if header[8:12] in (b"heic", b"heix", b"hevc", b"hevx"):
            return "image/heic"
        if header[8:12] in (b"mif1", b"msf1"):
            return "image/heif"
    return None


class DpPresignedUploadUrlSerializer(serializers.Serializer):
    content_type = serializers.ChoiceField(
        choices=list(settings.MODEL.USER.ALLOWED_DP_TYPES),
        write_only=True,
        error_messages={
            "required": "Please tell us the image type.",
            "invalid_choice": f"Please upload a {_allowed_dp_types_label()} image.",
        },
    )
    upload_url = serializers.CharField(read_only=True)
    fields = serializers.DictField(child=serializers.CharField(), read_only=True)
    key = serializers.CharField(read_only=True)
    expires_in = serializers.IntegerField(read_only=True)

    def create(self, validated_data):
        user = self.context["request"].user
        content_type = validated_data["content_type"]
        extension = settings.MODEL.USER.ALLOWED_DP_TYPES[content_type]
        folder = settings.MODEL.USER.IMAGE_UPLOAD_FOLDER.TEMPORARY
        key = f"{folder}{user.pk}/{uuid.uuid4().hex}.{extension}"

        client, bucket = _storage_client()
        expires_in = settings.MODEL.USER.DP_QUERYSTRING_EXPIRATION_SECONDS
        post = client.generate_presigned_post(
            Bucket=bucket,
            Key=key,
            Fields={"Content-Type": content_type},
            Conditions=[
                {"Content-Type": content_type},
                ["content-length-range", 1, settings.MODEL.USER.MAX_DP_SIZE_BYTES],
            ],
            ExpiresIn=expires_in,
        )
        return {
            "upload_url": post["url"],
            "fields": post["fields"],
            "key": key,
            "expires_in": expires_in,
        }


class DpPresignedUploadConfirmSerializer(serializers.Serializer):
    key = serializers.CharField(
        write_only=True,
        error_messages={
            "required": "The uploaded image key is missing.",
            "blank": "The uploaded image key is missing.",
        },
    )
    dp_url = serializers.SerializerMethodField(read_only=True)

    def get_dp_url(self, obj) -> str | None:
        return _dp_url(obj.dp)

    def validate_key(self, value):
        user = self.context["request"].user
        folder = settings.MODEL.USER.IMAGE_UPLOAD_FOLDER.TEMPORARY
        if ".." in value or not value.startswith(f"{folder}{user.pk}/"):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This image could not be used. Please upload it again.",
                        "developer_message": f"{DP_KEY_INVALID}: Send the key returned by the presigned upload URL endpoint.",
                    }
                }
            )

        client, bucket = _storage_client()
        try:
            # Read only the first 12 bytes of the file. This also tells us the full file size.
            head = client.get_object(Bucket=bucket, Key=value, Range="bytes=0-11")
        except ClientError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "We could not find the uploaded image. Please upload it again.",
                        "developer_message": f"{DP_NOT_FOUND}: Upload the file to the presigned URL before confirming.",
                    }
                }
            )

        _force_private(value)

        max_size = settings.MODEL.USER.MAX_DP_SIZE_BYTES
        if int(head["ContentRange"].split("/")[-1]) > max_size:
            client.delete_object(Bucket=bucket, Key=value)
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"Image cannot be larger than {max_size / (1024 * 1024):g} MB.",
                        "developer_message": f"{DP_TOO_LARGE}: Ask the user to choose a smaller image.",
                    }
                }
            )

        # Check what the file really is. Do not trust the type sent by the user.
        content_type = _image_type(head["Body"].read())

        if content_type not in settings.MODEL.USER.ALLOWED_DP_TYPES:
            client.delete_object(Bucket=bucket, Key=value)
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"Please upload a {_allowed_dp_types_label()} image.",
                        "developer_message": f"{DP_TYPE_INVALID}: Upload a valid image in an allowed format.",
                    }
                }
            )

        return {"temp_key": value, "etag": head["ETag"], "content_type": content_type}

    def update(self, instance, validated_data):
        upload = validated_data["key"]
        old_name = instance.dp.name if instance.dp else None
        extension = settings.MODEL.USER.ALLOWED_DP_TYPES[upload["content_type"]]
        folder = settings.MODEL.USER.IMAGE_UPLOAD_FOLDER.PROFILE_PICTURE
        new_name = f"{folder}{instance.pk}/{uuid.uuid4().hex}.{extension}"

        # Copy the file to a new place. The user cannot upload to this new place.
        # If the file was changed after we checked it, the copy will fail.
        client, bucket = _storage_client()
        try:
            client.copy_object(
                Bucket=bucket,
                Key=new_name,
                CopySource={"Bucket": bucket, "Key": upload["temp_key"]},
                CopySourceIfMatch=upload["etag"],
                ContentType=upload["content_type"],
                MetadataDirective="REPLACE",
                ACL="private",  # always private
            )
        except ClientError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This image could not be used. Please upload it again.",
                        "developer_message": f"{DP_NOT_FOUND}: Upload the file again.",
                    }
                }
            )

        instance.dp.name = new_name
        try:
            instance.save(update_fields=["dp"])
        except ValidationError as exc:
            client.delete_object(Bucket=bucket, Key=new_name)
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        client.delete_object(Bucket=bucket, Key=upload["temp_key"])

        # Remove the previous image from storage
        if old_name:
            instance.dp.storage.delete(old_name)

        return instance
