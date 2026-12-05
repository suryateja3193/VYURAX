"""Laboratory-only forensic evidence preservation for VYURAX.

This module preserves explicitly supplied synthetic artifact bytes.
It does not collect operating-system evidence, authenticate actors,
establish operational quarantine, execute remediation, or change
the durable ACRR lifecycle.

Policies, declared actor identities and expected custody checkpoints
must originate from trusted external administrative boundaries.

SQLite constraints and hash-linked records provide integrity checks
within the supported storage boundary. They do not protect against
an administrator rewriting the entire database and all trusted
external references.
"""

import hashlib
import hmac
import json
import os
import sqlite3

from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from types import MappingProxyType

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


MAX_ARTIFACT_BYTES = 1024 * 1024
MAX_REPOSITORY_BYTES = 64 * 1024 * 1024
MAX_REPOSITORY_ARTIFACTS = 1024
MAX_CUSTODY_EVENTS = 1024

GENESIS_DIGEST = "0" * 64

REPOSITORY_MARKER = "VYURAX-LAB-FORENSIC-EVIDENCE-V1"


class EvidenceCategory(str, Enum):
    """Permitted synthetic laboratory evidence categories."""

    CONFIGURATION_SNAPSHOT = "CONFIGURATION_SNAPSHOT"
    SECURITY_EVENT_SAMPLE = "SECURITY_EVENT_SAMPLE"
    SOFTWARE_INVENTORY = "SOFTWARE_INVENTORY"
    ISOLATION_OBSERVATION = "ISOLATION_OBSERVATION"


class CustodyAction(str, Enum):

    PRESERVED = "PRESERVED"
    TRANSFERRED = "TRANSFERRED"
    VERIFIED = "VERIFIED"


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value) > 256
    ):
        raise ValueError(
            f"Invalid canonical identifier: {name}."
        )

    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"Invalid UTF-8 identifier: {name}."
        ) from exc

    return value


def _identities(values, name):

    if type(values) is not frozenset or not values:
        raise ValueError(
            f"Nonempty immutable inventory required: {name}."
        )

    for value in values:
        _identifier(value, name)


def _digest(value, name):

    if (
        type(value) is not str
        or len(value) != 64
        or any(
            item not in "0123456789abcdef"
            for item in value
        )
    ):
        raise ValueError(
            f"Invalid SHA-256 digest: {name}."
        )

    return value


def _integer(value, name, minimum, maximum):

    if (
        type(value) is not int
        or not minimum <= value <= maximum
    ):
        raise ValueError(
            f"Invalid integer: {name}."
        )


def _timestamp(value):

    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(
            "Exact UTC datetime required."
        )

    return value.isoformat(
        timespec="microseconds"
    )


def _parse_timestamp(value):

    if type(value) is not str:
        raise ValueError(
            "Invalid stored timestamp."
        )

    parsed = datetime.fromisoformat(value)

    if _timestamp(parsed) != value:
        raise ValueError(
            "Noncanonical stored timestamp."
        )

    return parsed


def _canonical(payload):

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _hash(domain, payload):

    return hashlib.sha256(
        domain
        + _canonical(payload).encode("utf-8")
    ).hexdigest()


def _bytes(content, limit):

    if type(content) is not bytes:
        raise ValueError(
            "Exact immutable artifact bytes required."
        )

    if not 1 <= len(content) <= limit:
        raise ValueError(
            "Artifact size outside permitted limits."
        )

    return content


@dataclass(frozen=True, slots=True)
class ForensicEvidencePolicy:
    """Trusted provisioning snapshot for synthetic evidence only."""

    deployment_id: str
    policy_version: str
    source_ids: frozenset[str]
    collector_ids: frozenset[str]
    custodian_ids: frozenset[str]
    allowed_categories: frozenset[EvidenceCategory]

    max_artifact_bytes: int = MAX_ARTIFACT_BYTES
    max_repository_bytes: int = MAX_REPOSITORY_BYTES
    max_artifacts: int = MAX_REPOSITORY_ARTIFACTS
    enabled: bool = True

    def __post_init__(self):

        _identifier(self.deployment_id, "deployment_id")
        _identifier(self.policy_version, "policy_version")

        for name in (
            "source_ids",
            "collector_ids",
            "custodian_ids",
        ):
            _identities(getattr(self, name), name)

        if (
            type(self.allowed_categories) is not frozenset
            or not self.allowed_categories
            or any(
                type(item) is not EvidenceCategory
                for item in self.allowed_categories
            )
        ):
            raise ValueError(
                "Invalid evidence category inventory."
            )

        _integer(
            self.max_artifact_bytes,
            "max_artifact_bytes",
            1,
            MAX_ARTIFACT_BYTES,
        )

        _integer(
            self.max_repository_bytes,
            "max_repository_bytes",
            self.max_artifact_bytes,
            MAX_REPOSITORY_BYTES,
        )

        _integer(
            self.max_artifacts,
            "max_artifacts",
            1,
            MAX_REPOSITORY_ARTIFACTS,
        )

        if type(self.enabled) is not bool:
            raise ValueError(
                "Invalid policy enabled state."
            )

    @property
    def policy_digest(self):

        return _hash(
            b"VYURAX:FORENSIC:POLICY:V1\x00",
            {
                "deployment_id": self.deployment_id,
                "policy_version": self.policy_version,
                "source_ids": sorted(self.source_ids),
                "collector_ids": sorted(self.collector_ids),
                "custodian_ids": sorted(self.custodian_ids),
                "allowed_categories": sorted(
                    item.value
                    for item in self.allowed_categories
                ),
                "max_artifact_bytes": self.max_artifact_bytes,
                "max_repository_bytes": self.max_repository_bytes,
                "max_artifacts": self.max_artifacts,
                "enabled": self.enabled,
                "mode": "SYNTHETIC_LABORATORY",
            },
        )


@dataclass(frozen=True, slots=True)
class ForensicArtifact:

    deployment_id: str
    remediation_id: str
    recovery_id: str
    component_id: str
    active_component_id: str
    formation: str
    layer_id: int
    function: str
    component_generation: int
    active_component_generation: int
    strategy_generation: int
    active_strategy_id: str
    strategy_configuration_digest: str
    policy_version: str
    policy_digest: str
    source_id: str
    collector_id: str
    category: EvidenceCategory
    content_digest: str
    content_size: int
    collected_at: datetime

    def __post_init__(self):

        for name in (
            "deployment_id",
            "remediation_id",
            "recovery_id",
            "component_id",
            "active_component_id",
            "function",
            "active_strategy_id",
            "policy_version",
            "source_id",
            "collector_id",
        ):
            _identifier(getattr(self, name), name)

        if self.component_id == self.active_component_id:
            raise ValueError(
                "Artifact target and partner must differ."
            )

        if (
            type(self.formation) is not str
            or self.formation not in (
                "primary",
                "secondary",
            )
        ):
            raise ValueError(
                "Invalid artifact formation."
            )

        _integer(
            self.layer_id,
            "layer_id",
            1,
            8,
        )

        for name in (
            "component_generation",
            "active_component_generation",
            "strategy_generation",
        ):
            _integer(
                getattr(self, name),
                name,
                1 if name == "strategy_generation" else 0,
                (1 << 63) - 2,
            )

        for name in (
            "strategy_configuration_digest",
            "policy_digest",
            "content_digest",
        ):
            _digest(getattr(self, name), name)

        if type(self.category) is not EvidenceCategory:
            raise ValueError(
                "Invalid forensic evidence category."
            )

        _integer(
            self.content_size,
            "content_size",
            1,
            MAX_ARTIFACT_BYTES,
        )

        _timestamp(self.collected_at)

    def payload(self):

        payload = asdict(self)

        payload["category"] = self.category.value

        payload["collected_at"] = _timestamp(
            self.collected_at
        )

        return payload

    @property
    def artifact_id(self):

        return _hash(
            b"VYURAX:FORENSIC:ARTIFACT:V1\x00",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class CustodyEvent:

    artifact_id: str
    sequence: int
    previous_digest: str
    action: CustodyAction
    actor_id: str
    custodian_id: str
    occurred_at: datetime

    def __post_init__(self):

        _digest(self.artifact_id, "artifact_id")
        _digest(self.previous_digest, "previous_digest")

        _integer(
            self.sequence,
            "sequence",
            1,
            MAX_CUSTODY_EVENTS,
        )

        if type(self.action) is not CustodyAction:
            raise ValueError(
                "Invalid custody action."
            )

        _identifier(self.actor_id, "actor_id")
        _identifier(self.custodian_id, "custodian_id")

        _timestamp(self.occurred_at)

        if self.sequence == 1:

            if (
                self.action is not CustodyAction.PRESERVED
                or self.previous_digest != GENESIS_DIGEST
            ):
                raise ValueError(
                    "Invalid initial custody event."
                )

        elif (
            self.action is CustodyAction.PRESERVED
            or self.previous_digest == GENESIS_DIGEST
        ):
            raise ValueError(
                "Invalid subsequent custody event."
            )

    def payload(self):

        return {
            "artifact_id": self.artifact_id,
            "sequence": self.sequence,
            "previous_digest": self.previous_digest,
            "action": self.action.value,
            "actor_id": self.actor_id,
            "custodian_id": self.custodian_id,
            "occurred_at": _timestamp(self.occurred_at),
        }

    @property
    def event_digest(self):

        return _hash(
            b"VYURAX:FORENSIC:CUSTODY:V1\x00",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class PreservedEvidence:

    artifact: ForensicArtifact
    content: bytes
    custody: tuple[CustodyEvent, ...]

    @property
    def custody_head(self):

        return self.custody[-1].event_digest


def build_forensic_artifact(
    policy,
    record,
    context,
    *,
    source_id,
    collector_id,
    category,
    content,
    collected_at,
    assessment_time,
):
    """Build a synthetic artifact against supplied laboratory snapshots.

    A QUARANTINED model snapshot is a fixture prerequisite, not
    proof of actual quarantine or durable operational authorization.
    """

    if type(policy) is not ForensicEvidencePolicy:
        raise ValueError(
            "Expected forensic evidence policy."
        )

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected remediation record."
        )

    if type(context) is not TrustGenerationContext:
        raise ValueError(
            "Expected generation context."
        )

    policy = replace(policy)
    record = replace(record)
    context = replace(context)

    if not policy.enabled:
        raise PermissionError(
            "Evidence preservation policy disabled."
        )

    if record.state is not RemediationState.QUARANTINED:
        raise PermissionError(
            "Laboratory QUARANTINED snapshot required."
        )

    validate_remediation_generation(record, context)

    require_operational_generation_capacity(context)

    if policy.policy_version != record.policy_version:
        raise PermissionError(
            "Evidence policy version mismatch."
        )

    _identifier(source_id, "source_id")
    _identifier(collector_id, "collector_id")

    if source_id not in policy.source_ids:
        raise PermissionError(
            "Evidence source unauthorized."
        )

    if collector_id not in policy.collector_ids:
        raise PermissionError(
            "Evidence collector unauthorized."
        )

    if (
        type(category) is not EvidenceCategory
        or category not in policy.allowed_categories
    ):
        raise PermissionError(
            "Evidence category unauthorized."
        )

    _bytes(content, policy.max_artifact_bytes)

    _timestamp(collected_at)
    _timestamp(assessment_time)

    if not (
        record.updated_at
        <= collected_at
        <= assessment_time
    ):
        raise PermissionError(
            "Evidence collection timestamp outside interval."
        )

    return ForensicArtifact(
        deployment_id=policy.deployment_id,
        remediation_id=record.remediation_id,
        recovery_id=record.recovery_id,
        component_id=record.component_id,
        active_component_id=record.active_component_id,
        formation=record.formation,
        layer_id=record.layer_id,
        function=record.function,
        component_generation=record.component_generation,
        active_component_generation=(
            record.active_component_generation
        ),
        strategy_generation=record.strategy_generation,
        active_strategy_id=context.active_strategy_id,
        strategy_configuration_digest=(
            context.strategy_configuration_digest
        ),
        policy_version=policy.policy_version,
        policy_digest=policy.policy_digest,
        source_id=source_id,
        collector_id=collector_id,
        category=category,
        content_digest=hashlib.sha256(content).hexdigest(),
        content_size=len(content),
        collected_at=collected_at,
    )


def validate_artifact_content(artifact, content):

    if type(artifact) is not ForensicArtifact:
        raise ValueError(
            "Expected forensic artifact."
        )

    artifact = replace(artifact)

    _bytes(content, MAX_ARTIFACT_BYTES)

    if (
        len(content) != artifact.content_size
        or not hmac.compare_digest(
            hashlib.sha256(content).hexdigest(),
            artifact.content_digest,
        )
    ):
        raise RuntimeError(
            "Artifact content integrity mismatch."
        )

    return artifact


def validate_custody_chain(
    artifact,
    events,
    *,
    expected_head=None,
):
    """Validate hash-linked continuity and an optional trusted head."""

    if type(artifact) is not ForensicArtifact:
        raise ValueError(
            "Expected forensic artifact."
        )

    artifact = replace(artifact)

    if (
        type(events) is not tuple
        or not 1 <= len(events) <= MAX_CUSTODY_EVENTS
    ):
        raise ValueError(
            "Invalid custody event inventory."
        )

    previous = None

    for sequence, event in enumerate(events, 1):

        if type(event) is not CustodyEvent:
            raise ValueError(
                "Invalid custody event."
            )

        event = replace(event)

        if (
            event.artifact_id != artifact.artifact_id
            or event.sequence != sequence
        ):
            raise RuntimeError(
                "Custody identity or sequence mismatch."
            )

        if previous is None:

            if (
                event.actor_id != artifact.collector_id
                or event.occurred_at < artifact.collected_at
            ):
                raise RuntimeError(
                    "Initial custody provenance mismatch."
                )

        else:

            if (
                event.previous_digest
                != previous.event_digest
                or event.occurred_at < previous.occurred_at
            ):
                raise RuntimeError(
                    "Custody chain continuity mismatch."
                )

            if event.action is CustodyAction.TRANSFERRED:

                if (
                    event.actor_id != previous.custodian_id
                    or event.custodian_id
                    == previous.custodian_id
                ):
                    raise RuntimeError(
                        "Invalid custody transfer."
                    )

            elif event.action is CustodyAction.VERIFIED:

                if (
                    event.custodian_id
                    != previous.custodian_id
                ):
                    raise RuntimeError(
                        "Verification changed custody."
                    )

        previous = event

    head = previous.event_digest

    if expected_head is not None:

        _digest(expected_head, "expected_head")

        if not hmac.compare_digest(head, expected_head):
            raise RuntimeError(
                "Trusted custody checkpoint mismatch."
            )

    return head


class LaboratoryEvidenceRepository:
    """Dedicated, bounded SQLite storage for synthetic artifacts.

    Create explicitly in a private laboratory directory.
    Existing databases are opened only when the dedicated repository
    identity and expected schema are present.

    The repository is not an authenticated identity provider.
    All actor identities remain declared identities.
    """

    __slots__ = ("_path", "_policy")

    _SCHEMA = (
        """
        CREATE TABLE evidence_repository_identity (
            marker TEXT PRIMARY KEY NOT NULL,
            policy_digest TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE forensic_artifacts (
            artifact_id TEXT PRIMARY KEY NOT NULL,
            metadata TEXT NOT NULL,
            content BLOB NOT NULL
                CHECK(typeof(content) = 'blob'),
            content_size INTEGER NOT NULL
                CHECK(content_size BETWEEN 1 AND 1048576),
            CHECK(length(content) = content_size)
        )
        """,
        """
        CREATE TABLE forensic_custody (
            artifact_id TEXT NOT NULL,
            sequence INTEGER NOT NULL
                CHECK(sequence BETWEEN 1 AND 1024),
            event_digest TEXT NOT NULL UNIQUE,
            payload TEXT NOT NULL,
            PRIMARY KEY(artifact_id, sequence),
            FOREIGN KEY(artifact_id)
                REFERENCES forensic_artifacts(artifact_id)
                ON DELETE RESTRICT
        )
        """,
        """
        CREATE TRIGGER forensic_artifacts_no_update
        BEFORE UPDATE ON forensic_artifacts
        BEGIN
            SELECT RAISE(ABORT, 'Immutable forensic artifact');
        END
        """,
        """
        CREATE TRIGGER forensic_artifacts_no_delete
        BEFORE DELETE ON forensic_artifacts
        BEGIN
            SELECT RAISE(ABORT, 'Immutable forensic artifact');
        END
        """,
        """
        CREATE TRIGGER forensic_artifacts_no_replace
        BEFORE INSERT ON forensic_artifacts
        WHEN EXISTS (
            SELECT 1 FROM forensic_artifacts
            WHERE artifact_id = NEW.artifact_id
        )
        BEGIN
            SELECT RAISE(ABORT, 'Duplicate forensic artifact');
        END
        """,
        """
        CREATE TRIGGER forensic_custody_no_update
        BEFORE UPDATE ON forensic_custody
        BEGIN
            SELECT RAISE(ABORT, 'Append-only custody history');
        END
        """,
        """
        CREATE TRIGGER forensic_custody_no_delete
        BEFORE DELETE ON forensic_custody
        BEGIN
            SELECT RAISE(ABORT, 'Append-only custody history');
        END
        """,
        """
        CREATE TRIGGER forensic_custody_no_replace
        BEFORE INSERT ON forensic_custody
        WHEN EXISTS (
            SELECT 1 FROM forensic_custody
            WHERE (
                artifact_id = NEW.artifact_id
                AND sequence = NEW.sequence
            )
            OR event_digest = NEW.event_digest
        )
        BEGIN
            SELECT RAISE(ABORT, 'Duplicate custody event');
        END
        """,
        """
        CREATE TRIGGER forensic_custody_sequence
        BEFORE INSERT ON forensic_custody
        WHEN NEW.sequence != (
            SELECT COALESCE(MAX(sequence), 0) + 1
            FROM forensic_custody
            WHERE artifact_id = NEW.artifact_id
        )
        BEGIN
            SELECT RAISE(ABORT, 'Invalid custody sequence');
        END
        """,
        """
        CREATE TRIGGER forensic_identity_no_update
        BEFORE UPDATE ON evidence_repository_identity
        BEGIN
            SELECT RAISE(ABORT, 'Immutable repository identity');
        END
        """,
        """
        CREATE TRIGGER forensic_identity_no_delete
        BEFORE DELETE ON evidence_repository_identity
        BEGIN
            SELECT RAISE(ABORT, 'Immutable repository identity');
        END
        """,
        """
        CREATE TRIGGER forensic_identity_no_insert
        BEFORE INSERT ON evidence_repository_identity
        WHEN EXISTS (
            SELECT 1 FROM evidence_repository_identity
        )
        BEGIN
            SELECT RAISE(ABORT, 'Duplicate repository identity');
        END
        """,
    )

    def __init__(self, path, policy, *, create=False):

        if type(policy) is not ForensicEvidencePolicy:
            raise ValueError(
                "Expected forensic evidence policy."
            )

        self._policy = replace(policy)

        if type(create) is not bool:
            raise ValueError(
                "Invalid repository creation flag."
            )

        path = Path(path)

        if not path.is_absolute():
            raise ValueError(
                "Absolute repository path required."
            )

        if path.name != "laboratory-forensic-evidence.sqlite3":
            raise ValueError(
                "Dedicated laboratory repository filename required."
            )

        if (
            path.parent.resolve() != path.parent
            or path.is_symlink()
        ):
            raise PermissionError(
                "Canonical non-symlink repository path required."
            )

        parent = path.parent.stat()

        if (
            not path.parent.is_dir()
            or parent.st_uid != os.getuid()
            or parent.st_mode & 0o077
        ):
            raise PermissionError(
                "Private user-owned repository directory required."
            )

        self._path = path

        if create:

            descriptor = os.open(
                path,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW,
                0o600,
            )

            os.close(descriptor)

            try:

                with self._transaction(
                    write=True,
                    validate=False,
                ) as connection:

                    for statement in self._SCHEMA:
                        connection.execute(statement)

                    connection.execute(
                        """
                        INSERT INTO evidence_repository_identity
                        VALUES (?, ?)
                        """,
                        (
                            REPOSITORY_MARKER,
                            self._policy.policy_digest,
                        ),
                    )

                    self._validate_repository(connection)

            except BaseException:

                path.unlink()

                raise

        else:

            with self._transaction(write=False):
                pass

    def _connect(self):

        if (
            self._path.is_symlink()
            or not self._path.is_file()
        ):
            raise PermissionError(
                "Invalid evidence repository file."
            )

        status = self._path.stat()

        if (
            status.st_uid != os.getuid()
            or status.st_mode & 0o077
            or status.st_nlink != 1
        ):
            raise PermissionError(
                "Unsafe evidence repository file permissions."
            )

        connection = sqlite3.connect(
            self._path.as_uri() + "?mode=rw",
            uri=True,
            isolation_level=None,
            timeout=10,
        )

        try:

            connection.row_factory = sqlite3.Row

            connection.execute(
                "PRAGMA foreign_keys = ON"
            )

            connection.execute(
                "PRAGMA busy_timeout = 10000"
            )

            connection.execute(
                "PRAGMA synchronous = FULL"
            )

            connection.execute(
                "PRAGMA trusted_schema = OFF"
            )

            return connection

        except BaseException:

            connection.close()

            raise

    def _validate_repository(self, connection):

        expected = {}

        for statement in self._SCHEMA:

            tokens = statement.strip().split()

            expected[tokens[2]] = (
                " ".join(statement.split())
            )

        actual = {
            row["name"]: " ".join(row["sql"].split())
            for row in connection.execute(
                """
                SELECT name, sql
                FROM sqlite_master
                WHERE name NOT LIKE 'sqlite_%'
                """
            )
            if row["sql"] is not None
        }

        if actual != expected:
            raise RuntimeError(
                "Unexpected evidence repository schema."
            )

        rows = connection.execute(
            """
            SELECT marker, policy_digest
            FROM evidence_repository_identity
            """
        ).fetchall()

        if (
            len(rows) != 1
            or rows[0]["marker"] != REPOSITORY_MARKER
            or rows[0]["policy_digest"]
            != self._policy.policy_digest
        ):
            raise PermissionError(
                "Repository identity or policy mismatch."
            )

    @contextmanager
    def _transaction(self, *, write, validate=True):

        connection = self._connect()

        try:

            if not write:
                connection.execute(
                    "PRAGMA query_only = ON"
                )

            connection.execute(
                "BEGIN IMMEDIATE" if write else "BEGIN"
            )

            if validate:
                self._validate_repository(connection)

            yield connection

            connection.commit()

        except BaseException:

            if connection.in_transaction:
                connection.rollback()

            raise

        finally:

            connection.close()

    def _read(self, connection, artifact_id):

        _digest(artifact_id, "artifact_id")

        row = connection.execute(
            """
            SELECT artifact_id, metadata, content, content_size
            FROM forensic_artifacts
            WHERE artifact_id = ?
            """,
            (artifact_id,),
        ).fetchone()

        if row is None:
            return None

        try:

            payload = json.loads(row["metadata"])

            if _canonical(payload) != row["metadata"]:
                raise ValueError(
                    "Noncanonical artifact metadata."
                )

            payload["category"] = EvidenceCategory(
                payload["category"]
            )

            payload["collected_at"] = _parse_timestamp(
                payload["collected_at"]
            )

            artifact = ForensicArtifact(**payload)

            if (
                artifact.artifact_id != artifact_id
                or artifact.content_size
                != row["content_size"]
                or artifact.policy_digest
                != self._policy.policy_digest
                or artifact.deployment_id
                != self._policy.deployment_id
                or artifact.policy_version
                != self._policy.policy_version
                or artifact.source_id
                not in self._policy.source_ids
                or artifact.collector_id
                not in self._policy.collector_ids
                or artifact.category
                not in self._policy.allowed_categories
                or artifact.content_size
                > self._policy.max_artifact_bytes
            ):
                raise RuntimeError(
                    "Stored artifact binding mismatch."
                )

            content = row["content"]

            validate_artifact_content(
                artifact,
                content,
            )

            events = []

            rows = connection.execute(
                """
                SELECT sequence, event_digest, payload
                FROM forensic_custody
                WHERE artifact_id = ?
                ORDER BY sequence
                """,
                (artifact_id,),
            )

            for entry in rows:

                event_payload = json.loads(
                    entry["payload"]
                )

                if (
                    _canonical(event_payload)
                    != entry["payload"]
                ):
                    raise ValueError(
                        "Noncanonical custody payload."
                    )

                event_payload["action"] = CustodyAction(
                    event_payload["action"]
                )

                event_payload["occurred_at"] = (
                    _parse_timestamp(
                        event_payload["occurred_at"]
                    )
                )

                event = CustodyEvent(**event_payload)

                if (
                    event.sequence != entry["sequence"]
                    or event.event_digest
                    != entry["event_digest"]
                    or event.custodian_id
                    not in self._policy.custodian_ids
                ):
                    raise RuntimeError(
                        "Stored custody binding mismatch."
                    )

                allowed_actors = (
                    self._policy.collector_ids
                    if event.action is CustodyAction.PRESERVED
                    else self._policy.custodian_ids
                )

                if event.actor_id not in allowed_actors:
                    raise RuntimeError(
                        "Stored custody actor unauthorized."
                    )

                events.append(event)

            events = tuple(events)

            validate_custody_chain(
                artifact,
                events,
            )

            return PreservedEvidence(
                artifact=artifact,
                content=content,
                custody=events,
            )

        except (
            ValueError,
            TypeError,
            KeyError,
            RuntimeError,
        ) as exc:

            raise RuntimeError(
                "Invalid preserved evidence record."
            ) from exc

    def _append_event(self, connection, event):

        connection.execute(
            """
            INSERT INTO forensic_custody (
                artifact_id,
                sequence,
                event_digest,
                payload
            ) VALUES (?, ?, ?, ?)
            """,
            (
                event.artifact_id,
                event.sequence,
                event.event_digest,
                _canonical(event.payload()),
            ),
        )

    def preserve(
        self,
        record,
        context,
        *,
        source_id,
        collector_id,
        custodian_id,
        category,
        content,
        collected_at,
    ):

        _identifier(custodian_id, "custodian_id")

        if custodian_id not in self._policy.custodian_ids:
            raise PermissionError(
                "Initial custodian unauthorized."
            )

        with self._transaction(write=True) as connection:

            now = datetime.now(timezone.utc)

            artifact = build_forensic_artifact(
                self._policy,
                record,
                context,
                source_id=source_id,
                collector_id=collector_id,
                category=category,
                content=content,
                collected_at=collected_at,
                assessment_time=now,
            )

            if connection.execute(
                """
                SELECT 1 FROM forensic_artifacts
                WHERE artifact_id = ?
                """,
                (artifact.artifact_id,),
            ).fetchone() is not None:
                raise PermissionError(
                    "Artifact already preserved."
                )

            count, total = connection.execute(
                """
                SELECT COUNT(*),
                    COALESCE(SUM(content_size), 0)
                FROM forensic_artifacts
                """
            ).fetchone()

            if count >= self._policy.max_artifacts:
                raise PermissionError(
                    "Repository artifact count limit reached."
                )

            if (
                total + artifact.content_size
                > self._policy.max_repository_bytes
            ):
                raise PermissionError(
                    "Repository content limit reached."
                )

            event = CustodyEvent(
                artifact_id=artifact.artifact_id,
                sequence=1,
                previous_digest=GENESIS_DIGEST,
                action=CustodyAction.PRESERVED,
                actor_id=collector_id,
                custodian_id=custodian_id,
                occurred_at=now,
            )

            connection.execute(
                """
                INSERT INTO forensic_artifacts (
                    artifact_id,
                    metadata,
                    content,
                    content_size
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    artifact.artifact_id,
                    _canonical(artifact.payload()),
                    content,
                    artifact.content_size,
                ),
            )

            self._append_event(connection, event)

            result = self._read(
                connection,
                artifact.artifact_id,
            )

            if result != PreservedEvidence(
                artifact,
                content,
                (event,),
            ):
                raise RuntimeError(
                    "Preservation readback mismatch."
                )

            return result

    def read(self, artifact_id, *, expected_head=None):

        with self._transaction(write=False) as connection:

            result = self._read(connection, artifact_id)

            if result is None:

                if expected_head is not None:
                    raise RuntimeError(
                        "Expected preserved artifact is missing."
                    )

                return None

            validate_custody_chain(
                result.artifact,
                result.custody,
                expected_head=expected_head,
            )

            return result

    def append_custody(
        self,
        artifact_id,
        *,
        expected_head,
        action,
        actor_id,
        custodian_id,
    ):

        if not self._policy.enabled:
            raise PermissionError(
                "Evidence policy disabled."
            )

        _digest(expected_head, "expected_head")
        _identifier(actor_id, "actor_id")
        _identifier(custodian_id, "custodian_id")

        if (
            type(action) is not CustodyAction
            or action not in (
                CustodyAction.TRANSFERRED,
                CustodyAction.VERIFIED,
            )
        ):
            raise PermissionError(
                "Custody action unauthorized."
            )

        if (
            actor_id not in self._policy.custodian_ids
            or custodian_id not in self._policy.custodian_ids
        ):
            raise PermissionError(
                "Custody actor or recipient unauthorized."
            )

        with self._transaction(write=True) as connection:

            current = self._read(connection, artifact_id)

            if current is None:
                raise PermissionError(
                    "Unknown preserved artifact."
                )

            if not hmac.compare_digest(
                current.custody_head,
                expected_head,
            ):
                raise PermissionError(
                    "Stale custody checkpoint."
                )

            previous = current.custody[-1]

            if action is CustodyAction.TRANSFERRED:

                if (
                    actor_id != previous.custodian_id
                    or custodian_id == previous.custodian_id
                ):
                    raise PermissionError(
                        "Invalid custody transfer."
                    )

            elif custodian_id != previous.custodian_id:

                raise PermissionError(
                    "Verification cannot transfer custody."
                )

            if len(current.custody) >= MAX_CUSTODY_EVENTS:
                raise PermissionError(
                    "Custody event limit reached."
                )

            event = CustodyEvent(
                artifact_id=artifact_id,
                sequence=previous.sequence + 1,
                previous_digest=previous.event_digest,
                action=action,
                actor_id=actor_id,
                custodian_id=custodian_id,
                occurred_at=datetime.now(timezone.utc),
            )

            proposed = current.custody + (event,)

            validate_custody_chain(
                current.artifact,
                proposed,
            )

            self._append_event(connection, event)

            result = self._read(connection, artifact_id)

            if result != PreservedEvidence(
                current.artifact,
                current.content,
                proposed,
            ):
                raise RuntimeError(
                    "Custody readback mismatch."
                )

            return result

    def inventory(self):

        """Return detached artifact identities without content."""

        with self._transaction(write=False) as connection:

            return tuple(
                row["artifact_id"]
                for row in connection.execute(
                    """
                    SELECT artifact_id
                    FROM forensic_artifacts
                    ORDER BY artifact_id
                    """
                )
            )


def authorize_operational_evidence_preservation(evidence):

    """Reject synthetic evidence as an operational authorization."""

    if type(evidence) is not PreservedEvidence:
        raise ValueError(
            "Expected preserved laboratory evidence."
        )

    validate_artifact_content(
        evidence.artifact,
        evidence.content,
    )

    validate_custody_chain(
        evidence.artifact,
        evidence.custody,
    )

    raise PermissionError(
        "Synthetic evidence cannot authorize operational lifecycle progression."
    )
