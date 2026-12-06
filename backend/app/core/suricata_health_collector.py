"""Bounded read-only Suricata EVE health evidence collection."""

from datetime import datetime, timezone
import json
import os
import stat
from pathlib import Path

from backend.app.core.suricata_health import (
    SuricataHealthEvidence,
)


MAX_READ_BYTES = 1024 * 1024


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required.")

    return value.astimezone(timezone.utc)


def _unique_pairs(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")
        result[key] = value

    return result


def _reject_constant(value):
    raise ValueError("Invalid JSON constant.")


def _file_snapshot(path, max_bytes):
    """Read a bounded tail from an approved regular file."""

    flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | os.O_CLOEXEC
    )

    descriptor = os.open(path, flags)

    try:
        before = os.fstat(descriptor)

        if not stat.S_ISREG(before.st_mode):
            raise OSError("Non-regular evidence source.")

        offset = max(0, before.st_size - max_bytes)

        os.lseek(descriptor, offset, os.SEEK_SET)

        chunks = []
        remaining = max_bytes

        while remaining:
            chunk = os.read(descriptor, min(remaining, 65536))

            if not chunk:
                break

            chunks.append(chunk)
            remaining -= len(chunk)

        data = b"".join(chunks)

        after = os.fstat(descriptor)
        current = os.stat(path, follow_symlinks=False)

        def identity(info):
            return (
                info.st_dev,
                info.st_ino,
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
            )

        if (
            identity(before) != identity(after)
            or identity(after) != identity(current)
        ):
            raise OSError("Evidence source changed during collection.")

        return data, offset

    finally:
        os.close(descriptor)


def _latest_timestamp(data, offset, observed_at):
    """Use complete valid EVE records only."""

    if not data:
        return None

    if offset:
        separator = data.find(b"\n")

        if separator < 0:
            return None

        data = data[separator + 1:]

    if not data:
        return None

    lines = data.split(b"\n")

    # A partially written final record is not accepted.
    if not data.endswith(b"\n"):
        lines.pop()

    latest = None

    for line in lines:
        if not line.strip():
            continue

        record = json.loads(
            line.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )

        if type(record) is not dict:
            raise ValueError("Invalid EVE record.")

        if (
            type(record.get("event_type")) is not str
            or not record["event_type"]
        ):
            raise ValueError("Invalid EVE event type.")

        value = record.get("timestamp")

        if type(value) is not str:
            raise ValueError("Missing EVE timestamp.")

        timestamp = _utc(datetime.fromisoformat(value))

        if timestamp > observed_at:
            raise ValueError("Future EVE timestamp.")

        if latest is None or timestamp > latest:
            latest = timestamp

    return latest


class SuricataHealthCollector:
    """Collect file evidence without starting or controlling a sensor.

    The configured path must come from trusted application
    configuration, not an unrestricted external request.

    Process and configuration validity are externally supplied.
    File readability does not establish configuration validity.
    """

    def __init__(self, eve_path, *, max_bytes=MAX_READ_BYTES):
        path = Path(eve_path)

        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("Absolute canonical EVE path required.")

        if (
            type(max_bytes) is not int
            or not 1 <= max_bytes <= MAX_READ_BYTES
        ):
            raise ValueError("Invalid evidence read limit.")

        self._path = path
        self._max_bytes = max_bytes

    def collect(
        self,
        *,
        observed_at,
        process_running=None,
        configuration_valid=None,
    ):
        observed_at = _utc(observed_at)

        for value in (process_running, configuration_valid):
            if value is not None and type(value) is not bool:
                raise ValueError("Invalid external health evidence.")

        readable = True
        timestamp = None

        try:
            data, offset = _file_snapshot(
                self._path, self._max_bytes
            )

            timestamp = _latest_timestamp(
                data, offset, observed_at
            )

        except (
            OSError,
            ValueError,
            UnicodeError,
            OverflowError,
            RecursionError,
        ):
            readable = False

        return SuricataHealthEvidence(
            process_running=process_running,
            telemetry_readable=readable,
            configuration_valid=configuration_valid,
            last_telemetry_at=timestamp,
            observed_at=observed_at,
        )
