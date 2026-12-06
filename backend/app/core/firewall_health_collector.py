"""Passive firewall evidence collection from supplied snapshots."""

from datetime import datetime, timezone
import json
import hashlib

from backend.app.core.firewall_health import (
    FirewallHealthEvidence,
)


MAX_SNAPSHOT_BYTES = 1024 * 1024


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


def _validate_digest(value):
    if value is None:
        return

    if (
        type(value) is not str
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError("Invalid expected digest.")


def _parse_snapshot(snapshot):
    document = json.loads(
        snapshot.decode("utf-8"),
        object_pairs_hook=_unique_pairs,
        parse_constant=_reject_constant,
    )

    if type(document) is not dict:
        raise ValueError("Invalid firewall snapshot.")

    entries = document.get("nftables")

    if type(entries) is not list:
        raise ValueError("Invalid nftables inventory.")

    for entry in entries:
        if type(entry) is not dict or len(entry) != 1:
            raise ValueError("Invalid nftables entry.")

        name, value = next(iter(entry.items()))

        if not name or type(value) is not dict:
            raise ValueError("Invalid nftables object.")

    return document


class FirewallHealthCollector:
    """Evaluate externally supplied, bounded firewall snapshots.

    This collector does not execute firewall commands.

    Backend availability and enforcement verification require
    independent evidence. A readable ruleset alone is insufficient.
    """

    def __init__(self, *, max_bytes=MAX_SNAPSHOT_BYTES):
        if (
            type(max_bytes) is not int
            or not 1 <= max_bytes <= MAX_SNAPSHOT_BYTES
        ):
            raise ValueError("Invalid snapshot size limit.")

        self._max_bytes = max_bytes

    def collect(
        self,
        snapshot,
        *,
        observed_at,
        backend_available=None,
        expected_digest=None,
        enforcement_verified=None,
    ):
        observed_at = _utc(observed_at)
        _validate_digest(expected_digest)

        for value in (backend_available, enforcement_verified):
            if value is not None and type(value) is not bool:
                raise ValueError("Invalid external evidence.")

        if snapshot is not None and type(snapshot) is not bytes:
            raise ValueError("Snapshot must contain immutable bytes.")

        readable = None
        consistent = None

        if snapshot is not None:
            readable = False

            if 0 < len(snapshot) <= self._max_bytes:
                try:
                    _parse_snapshot(snapshot)
                    readable = True

                    if expected_digest is not None:
                        consistent = (
                            hashlib.sha256(snapshot).hexdigest()
                            == expected_digest
                        )

                except (
                    ValueError,
                    UnicodeError,
                    RecursionError,
                    OverflowError,
                ):
                    readable = False

        return FirewallHealthEvidence(
            backend_available=backend_available,
            ruleset_readable=readable,
            policy_consistent=consistent,
            enforcement_verified=enforcement_verified,
            observed_at=observed_at,
        )
