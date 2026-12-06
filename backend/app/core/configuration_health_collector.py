"""Bounded read-only configuration integrity evidence collection."""

from datetime import datetime, timezone
import hashlib
import os
import stat
from pathlib import Path

from backend.app.core.configuration_health import (
    ConfigurationHealthEvidence,
)


MAX_CONFIGURATION_BYTES = 1024 * 1024


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required.")

    return value.astimezone(timezone.utc)


def _digest(value):
    if (
        type(value) is not str
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError("Invalid expected configuration digest.")

    return value


def _identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _snapshot(path, max_bytes):
    descriptor = os.open(
        path,
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | os.O_CLOEXEC,
    )

    try:
        before = os.fstat(descriptor)

        if not stat.S_ISREG(before.st_mode):
            raise OSError("Non-regular configuration source.")

        if before.st_nlink != 1:
            raise OSError("Unexpected hard-linked configuration.")

        if before.st_size > max_bytes:
            raise OSError("Configuration exceeds size limit.")

        fingerprint = hashlib.sha256()
        total = 0

        while True:
            remaining = max_bytes - total + 1

            chunk = os.read(
                descriptor,
                min(65536, remaining),
            )

            if not chunk:
                break

            total += len(chunk)

            if total > max_bytes:
                raise OSError("Configuration exceeds size limit.")

            fingerprint.update(chunk)

        after = os.fstat(descriptor)
        current = os.stat(path, follow_symlinks=False)

        if (
            _identity(before) != _identity(after)
            or _identity(after) != _identity(current)
            or total != before.st_size
        ):
            raise OSError("Configuration changed during collection.")

        return fingerprint.hexdigest(), after

    finally:
        os.close(descriptor)


class ConfigurationHealthCollector:
    """Collect integrity measurements without configuration mutation.

    Paths and expected digests must originate from trusted
    application configuration.

    Schema validity remains independently supplied evidence.
    Mode checks do not establish complete ACL or MAC policy.
    """

    def __init__(
        self,
        path,
        *,
        expected_digest,
        expected_uid=None,
        forbidden_mode_bits=0o022,
        max_bytes=MAX_CONFIGURATION_BYTES,
    ):
        path = Path(path)

        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("Absolute canonical path required.")

        if (
            expected_uid is not None
            and (
                type(expected_uid) is not int
                or expected_uid < 0
            )
        ):
            raise ValueError("Invalid expected owner.")

        if (
            type(forbidden_mode_bits) is not int
            or not 0 <= forbidden_mode_bits <= 0o7777
        ):
            raise ValueError("Invalid mode policy.")

        if (
            type(max_bytes) is not int
            or not 1 <= max_bytes <= MAX_CONFIGURATION_BYTES
        ):
            raise ValueError("Invalid configuration size limit.")

        self._path = path
        self._expected_digest = _digest(expected_digest)
        self._expected_uid = expected_uid
        self._forbidden_mode_bits = forbidden_mode_bits
        self._max_bytes = max_bytes

    def collect(self, *, observed_at, schema_valid=None):
        observed_at = _utc(observed_at)

        if schema_valid is not None and type(schema_valid) is not bool:
            raise ValueError("Invalid schema validity evidence.")

        readable = False
        observed_digest = None
        permissions_verified = None

        try:
            observed_digest, info = _snapshot(
                self._path,
                self._max_bytes,
            )

            readable = True
            mode = stat.S_IMODE(info.st_mode)

            if mode & self._forbidden_mode_bits:
                permissions_verified = False

            elif self._expected_uid is None:
                permissions_verified = None

            else:
                permissions_verified = (
                    info.st_uid == self._expected_uid
                )

        except OSError:
            readable = False
            observed_digest = None
            permissions_verified = None

        return ConfigurationHealthEvidence(
            expected_digest=self._expected_digest,
            observed_digest=observed_digest,
            configuration_readable=readable,
            permissions_verified=permissions_verified,
            schema_valid=schema_valid,
            observed_at=observed_at,
        )
