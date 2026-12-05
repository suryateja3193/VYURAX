"""Permanent synthetic forensic evidence security regression."""

import sqlite3

from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest

from backend.app.core.forensic_evidence import (
    CustodyAction,
    EvidenceCategory,
    ForensicEvidencePolicy,
    LaboratoryEvidenceRepository,
    authorize_operational_evidence_preservation,
    build_forensic_artifact,
    validate_artifact_content,
    validate_custody_chain,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from test_quarantine_policy import quarantine_case


CONTENT = b"synthetic laboratory configuration evidence"


@pytest.fixture
def evidence_case(quarantine_case, tmp_path):

    record = replace(
        quarantine_case["record"],
        state=RemediationState.QUARANTINED,
    )

    policy = ForensicEvidencePolicy(
        deployment_id="laboratory",
        policy_version=record.policy_version,
        source_ids=frozenset({"synthetic-source"}),
        collector_ids=frozenset({"collector"}),
        custodian_ids=frozenset({
            "custodian-one",
            "custodian-two",
        }),
        allowed_categories=frozenset({
            EvidenceCategory.CONFIGURATION_SNAPSHOT,
            EvidenceCategory.SECURITY_EVENT_SAMPLE,
        }),
    )

    directory = tmp_path / "private-evidence"

    directory.mkdir(mode=0o700)

    path = (
        directory
        / "laboratory-forensic-evidence.sqlite3"
    )

    repository = LaboratoryEvidenceRepository(
        path,
        policy,
        create=True,
    )

    return {
        "record": record,
        "context": quarantine_case["context"],
        "policy": policy,
        "repository": repository,
        "path": path,
    }


def artifact_arguments(case):

    return {
        "source_id": "synthetic-source",
        "collector_id": "collector",
        "category": (
            EvidenceCategory.CONFIGURATION_SNAPSHOT
        ),
        "content": CONTENT,
        "collected_at": case["record"].updated_at,
    }


def build(case, **changes):

    arguments = {
        "policy": case["policy"],
        "record": case["record"],
        "context": case["context"],
        "assessment_time": datetime.now(timezone.utc),
        **artifact_arguments(case),
    }

    arguments.update(changes)

    return build_forensic_artifact(**arguments)


def preserve(case, **changes):

    arguments = {
        **artifact_arguments(case),
        "custodian_id": "custodian-one",
    }

    arguments.update(changes)

    return case["repository"].preserve(
        case["record"],
        case["context"],
        **arguments,
    )


def transfer(case, evidence, **changes):

    arguments = {
        "expected_head": evidence.custody_head,
        "action": CustodyAction.TRANSFERRED,
        "actor_id": "custodian-one",
        "custodian_id": "custodian-two",
    }

    arguments.update(changes)

    return case["repository"].append_custody(
        evidence.artifact.artifact_id,
        **arguments,
    )


def test_preservation_and_restart_readback(evidence_case):

    case = evidence_case

    evidence = preserve(case)

    assert evidence.content == CONTENT
    assert evidence.artifact == build(case)

    assert len(evidence.custody) == 1

    assert evidence.custody[0].action is (
        CustodyAction.PRESERVED
    )

    assert validate_artifact_content(
        evidence.artifact,
        CONTENT,
    ) == evidence.artifact

    assert validate_custody_chain(
        evidence.artifact,
        evidence.custody,
        expected_head=evidence.custody_head,
    ) == evidence.custody_head

    reopened = LaboratoryEvidenceRepository(
        case["path"],
        case["policy"],
    )

    assert reopened.read(
        evidence.artifact.artifact_id,
        expected_head=evidence.custody_head,
    ) == evidence

    assert reopened.inventory() == (
        evidence.artifact.artifact_id,
    )

    assert case["record"].state is (
        RemediationState.QUARANTINED
    )

    with pytest.raises(PermissionError):

        authorize_operational_evidence_preservation(
            evidence
        )


@pytest.mark.parametrize("mode", [
    "disabled-policy",
    "wrong-policy-version",
    "wrong-lifecycle",
    "stale-generation",
    "unknown-source",
    "unknown-collector",
    "unknown-category",
    "string-category",
    "empty-content",
    "mutable-content",
    "oversized-content",
    "early-collection",
    "future-collection",
    "naive-timestamp",
])
def test_invalid_artifact_authorization(
    evidence_case,
    mode,
):

    case = evidence_case
    changes = {}
    expected = PermissionError

    if mode == "disabled-policy":

        changes["policy"] = replace(
            case["policy"],
            enabled=False,
        )

    elif mode == "wrong-policy-version":

        changes["policy"] = replace(
            case["policy"],
            policy_version="another-policy",
        )

    elif mode == "wrong-lifecycle":

        changes["record"] = replace(
            case["record"],
            state=RemediationState.PREPARED,
        )

    elif mode == "stale-generation":

        changes["context"] = replace(
            case["context"],
            component_generation=(
                case["context"].component_generation + 1
            ),
        )

        expected = ValueError

    elif mode == "unknown-source":

        changes["source_id"] = "unknown-source"

    elif mode == "unknown-collector":

        changes["collector_id"] = "unknown-collector"

    elif mode == "unknown-category":

        changes["category"] = (
            EvidenceCategory.SOFTWARE_INVENTORY
        )

    elif mode == "string-category":

        changes["category"] = (
            "CONFIGURATION_SNAPSHOT"
        )

    elif mode == "empty-content":

        changes["content"] = b""
        expected = ValueError

    elif mode == "mutable-content":

        changes["content"] = bytearray(CONTENT)
        expected = ValueError

    elif mode == "oversized-content":

        changes["content"] = b"x" * (1024 * 1024 + 1)
        expected = ValueError

    elif mode == "early-collection":

        changes["collected_at"] = (
            case["record"].updated_at
            - timedelta(microseconds=1)
        )

    elif mode == "future-collection":

        changes["collected_at"] = (
            datetime.now(timezone.utc)
            + timedelta(days=1)
        )

    else:

        changes["collected_at"] = (
            case["record"].updated_at.replace(
                tzinfo=None
            )
        )

        expected = ValueError

    with pytest.raises(expected):

        build(case, **changes)

    assert case["repository"].inventory() == ()


@pytest.mark.parametrize("field,value", [
    ("source_ids", frozenset()),
    ("collector_ids", {"collector"}),
    ("custodian_ids", frozenset({"invalid\x00id"})),
    ("allowed_categories", frozenset()),
    ("allowed_categories", frozenset({
        "CONFIGURATION_SNAPSHOT",
    })),
    ("max_artifact_bytes", 0),
    ("max_artifact_bytes", 1024 * 1024 + 1),
    ("max_repository_bytes", 0),
    ("max_artifacts", True),
    ("max_artifacts", 1025),
    ("enabled", 1),
    ("deployment_id", " invalid"),
])
def test_invalid_evidence_policy(
    evidence_case,
    field,
    value,
):

    with pytest.raises(ValueError):

        replace(
            evidence_case["policy"],
            **{field: value},
        )


def test_artifact_integrity_and_immutability(evidence_case):

    case = evidence_case

    evidence = preserve(case)

    changed = bytes(
        [CONTENT[0] ^ 1]
    ) + CONTENT[1:]

    with pytest.raises(RuntimeError):

        validate_artifact_content(
            evidence.artifact,
            changed,
        )

    with pytest.raises(RuntimeError):

        validate_artifact_content(
            evidence.artifact,
            CONTENT + b"x",
        )

    with pytest.raises(FrozenInstanceError):

        evidence.artifact.content_digest = "f" * 64

    with pytest.raises(FrozenInstanceError):

        evidence.custody[0].actor_id = "other"

    assert case["repository"].read(
        evidence.artifact.artifact_id
    ) == evidence


@pytest.mark.parametrize("field,value", [
    ("remediation_id", "other-remediation"),
    ("recovery_id", "other-recovery"),
    ("source_id", "other-source"),
    ("collector_id", "other-collector"),
    ("policy_digest", "f" * 64),
    ("strategy_configuration_digest", "e" * 64),
    ("content_digest", "d" * 64),
])
def test_metadata_digest_binding(
    evidence_case,
    field,
    value,
):

    artifact = build(evidence_case)

    modified = replace(
        artifact,
        **{field: value},
    )

    assert modified.artifact_id != artifact.artifact_id


def test_duplicate_artifact_denied(evidence_case):

    case = evidence_case

    original = preserve(case)

    with pytest.raises(
        PermissionError,
        match="already preserved",
    ):

        preserve(case)

    assert case["repository"].inventory() == (
        original.artifact.artifact_id,
    )

    assert case["repository"].read(
        original.artifact.artifact_id
    ) == original


def test_custody_transfer_and_verification(evidence_case):

    case = evidence_case

    original = preserve(case)

    transferred = transfer(case, original)

    assert len(transferred.custody) == 2

    assert transferred.custody[1].previous_digest == (
        original.custody_head
    )

    assert transferred.custody[1].custodian_id == (
        "custodian-two"
    )

    verified = case["repository"].append_custody(
        original.artifact.artifact_id,
        expected_head=transferred.custody_head,
        action=CustodyAction.VERIFIED,
        actor_id="custodian-one",
        custodian_id="custodian-two",
    )

    assert len(verified.custody) == 3

    assert verified.content == CONTENT

    assert verified.artifact == original.artifact

    assert verified.custody[:2] == transferred.custody

    assert verified.custody[2].action is (
        CustodyAction.VERIFIED
    )

    assert validate_custody_chain(
        verified.artifact,
        verified.custody,
        expected_head=verified.custody_head,
    ) == verified.custody_head

    with pytest.raises(
        RuntimeError,
        match="checkpoint mismatch",
    ):

        case["repository"].read(
            original.artifact.artifact_id,
            expected_head=original.custody_head,
        )


@pytest.mark.parametrize("mode", [
    "unknown-actor",
    "unknown-recipient",
    "wrong-current-custodian",
    "self-transfer",
    "stale-head",
    "repeated-preservation",
    "verification-transfer",
    "string-action",
])
def test_unauthorized_custody_rejected(
    evidence_case,
    mode,
):

    case = evidence_case

    original = preserve(case)

    changes = {}

    if mode == "unknown-actor":

        changes["actor_id"] = "unknown"

    elif mode == "unknown-recipient":

        changes["custodian_id"] = "unknown"

    elif mode == "wrong-current-custodian":

        changes["actor_id"] = "custodian-two"

    elif mode == "self-transfer":

        changes["custodian_id"] = "custodian-one"

    elif mode == "stale-head":

        changes["expected_head"] = "f" * 64

    elif mode == "repeated-preservation":

        changes["action"] = CustodyAction.PRESERVED

    elif mode == "verification-transfer":

        changes["action"] = CustodyAction.VERIFIED

    else:

        changes["action"] = "TRANSFERRED"

    with pytest.raises(PermissionError):

        transfer(case, original, **changes)

    assert case["repository"].read(
        original.artifact.artifact_id
    ) == original


@pytest.mark.parametrize("mode", [
    "modified-actor",
    "modified-link",
    "removed-event",
    "reordered-events",
    "wrong-artifact",
    "backward-time",
])
def test_custody_tampering_rejected(
    evidence_case,
    mode,
):

    case = evidence_case

    original = preserve(case)

    transferred = transfer(case, original)

    first, second = transferred.custody

    if mode == "modified-actor":

        events = (
            first,
            replace(second, actor_id="custodian-two"),
        )

    elif mode == "modified-link":

        events = (
            first,
            replace(second, previous_digest="f" * 64),
        )

    elif mode == "removed-event":

        events = (first,)

    elif mode == "reordered-events":

        events = (second, first)

    elif mode == "wrong-artifact":

        events = (
            first,
            replace(second, artifact_id="f" * 64),
        )

    else:

        events = (
            first,
            replace(
                second,
                occurred_at=(
                    first.occurred_at
                    - timedelta(microseconds=1)
                ),
            ),
        )

    with pytest.raises(RuntimeError):

        validate_custody_chain(
            original.artifact,
            events,
            expected_head=transferred.custody_head,
        )


@pytest.mark.parametrize("statement", [
    "UPDATE forensic_artifacts SET content = content",
    "DELETE FROM forensic_artifacts",
    """
    INSERT OR REPLACE INTO forensic_artifacts
    SELECT * FROM forensic_artifacts
    """,
    "UPDATE forensic_custody SET payload = payload",
    "DELETE FROM forensic_custody",
    """
    INSERT OR REPLACE INTO forensic_custody
    SELECT * FROM forensic_custody
    """,
    """
    UPDATE evidence_repository_identity
    SET marker = marker
    """,
    "DELETE FROM evidence_repository_identity",
])
def test_database_append_only_constraints(
    evidence_case,
    statement,
):

    case = evidence_case

    original = preserve(case)

    connection = sqlite3.connect(case["path"])

    try:

        connection.execute("PRAGMA foreign_keys = ON")

        with pytest.raises(sqlite3.IntegrityError):

            connection.execute(statement)

        connection.rollback()

    finally:

        connection.close()

    assert case["repository"].read(
        original.artifact.artifact_id
    ) == original


@pytest.mark.parametrize("mode", [
    "artifact-readback",
    "custody-insert",
    "custody-readback",
])
def test_transaction_failure_rollback(
    evidence_case,
    monkeypatch,
    mode,
):

    case = evidence_case

    repository = case["repository"]

    existing = None

    if mode != "artifact-readback":
        existing = preserve(case)

    original_read = LaboratoryEvidenceRepository._read

    original_append = (
        LaboratoryEvidenceRepository._append_event
    )

    calls = []

    def fail_read(self, connection, artifact_id):

        result = original_read(
            self,
            connection,
            artifact_id,
        )

        calls.append(True)

        if (
            mode == "artifact-readback"
            or len(calls) == 2
        ):
            raise RuntimeError(
                "Controlled evidence readback failure"
            )

        return result

    def fail_append(self, connection, event):

        original_append(self, connection, event)

        raise RuntimeError(
            "Controlled custody insertion failure"
        )

    with monkeypatch.context() as patch:

        if mode == "custody-insert":

            patch.setattr(
                LaboratoryEvidenceRepository,
                "_append_event",
                fail_append,
            )

        else:

            patch.setattr(
                LaboratoryEvidenceRepository,
                "_read",
                fail_read,
            )

        with pytest.raises(
            RuntimeError,
            match="Controlled",
        ):

            if existing is None:
                preserve(case)
            else:
                transfer(case, existing)

    if existing is None:

        assert repository.inventory() == ()

        assert preserve(case).content == CONTENT

    else:

        assert repository.read(
            existing.artifact.artifact_id
        ) == existing

        assert len(
            transfer(case, existing).custody
        ) == 2


@pytest.mark.parametrize("mode", [
    "count-limit",
    "content-limit",
])
def test_repository_storage_limits(
    evidence_case,
    tmp_path,
    mode,
):

    case = dict(evidence_case)

    policy = replace(
        case["policy"],
        max_artifact_bytes=64,
        max_repository_bytes=64,
        max_artifacts=1 if mode == "count-limit" else 4,
    )

    directory = tmp_path / "limited"

    directory.mkdir(mode=0o700)

    repository = LaboratoryEvidenceRepository(
        directory
        / "laboratory-forensic-evidence.sqlite3",
        policy,
        create=True,
    )

    case["repository"] = repository
    case["policy"] = policy

    content = (
        b"a" if mode == "count-limit"
        else b"a" * 40
    )

    original = preserve(
        case,
        content=content,
    )

    with pytest.raises(
        PermissionError,
        match="limit",
    ):

        preserve(
            case,
            content=(
                b"b" if mode == "count-limit"
                else b"b" * 40
            ),
        )

    assert repository.inventory() == (
        original.artifact.artifact_id,
    )


def test_concurrent_custody_checkpoint_consumption(
    evidence_case,
):

    case = evidence_case

    original = preserve(case)

    barrier = Barrier(2)

    def worker():

        barrier.wait(timeout=10)

        try:

            return "accepted", transfer(case, original)

        except PermissionError as exc:

            return "denied", str(exc)

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(2)
        ]

        results = [
            future.result(timeout=25)
            for future in futures
        ]

    assert sorted(
        status for status, _ in results
    ) == ["accepted", "denied"]

    current = case["repository"].read(
        original.artifact.artifact_id
    )

    assert len(current.custody) == 2

    assert current.content == CONTENT


@pytest.mark.parametrize("mode", [
    "wrong-policy",
    "existing-create",
    "wrong-filename",
    "unsafe-permissions",
    "foreign-database",
])
def test_repository_boundary_rejection(
    evidence_case,
    tmp_path,
    mode,
):

    case = evidence_case

    original = preserve(case)

    path = case["path"]
    policy = case["policy"]
    create = False

    expected = PermissionError

    if mode == "wrong-policy":

        policy = replace(
            policy,
            policy_version="different-policy",
        )

    elif mode == "existing-create":

        create = True
        expected = FileExistsError

    elif mode == "wrong-filename":

        path = path.parent / "runtime.sqlite3"
        expected = ValueError

    elif mode == "unsafe-permissions":

        path.chmod(0o644)

    else:

        directory = tmp_path / "foreign-database"
        directory.mkdir(mode=0o700)

        path = (
            directory
            / "laboratory-forensic-evidence.sqlite3"
        )

        connection = sqlite3.connect(path)

        try:

            connection.execute(
                "CREATE TABLE unrelated (value TEXT)"
            )

            connection.commit()

        finally:

            connection.close()

        path.chmod(0o600)

        expected = RuntimeError

    try:

        with pytest.raises(expected):

            LaboratoryEvidenceRepository(
                path,
                policy,
                create=create,
            )

    finally:

        if mode == "unsafe-permissions":
            path.chmod(0o600)

    assert case["repository"].read(
        original.artifact.artifact_id
    ) == original


def test_unknown_artifact_and_custodian(evidence_case):

    case = evidence_case

    assert case["repository"].read(
        "f" * 64
    ) is None

    with pytest.raises(RuntimeError):

        case["repository"].read(
            "f" * 64,
            expected_head="e" * 64,
        )

    with pytest.raises(PermissionError):

        preserve(
            case,
            custodian_id="unknown-custodian",
        )

    assert case["repository"].inventory() == ()
