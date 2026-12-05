"""Continuous laboratory recovery regression.

This module does not authorize operational remediation,
trust restoration, or release of durable ACRR ownership.
"""

from contextlib import closing
from datetime import datetime, timezone
from dataclasses import replace

import pytest

from backend.app.core.event_store import EventStore
from backend.app.core.component_manager import (
    ComponentManager,
    SecurityComponent,
    ComponentRole,
    ComponentStatus,
    Formation,
)
from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.trust_generation import TrustGenerationContext
from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
    VerificationType,
    VerificationOutcome,
)

from test_operation_ownership import (
    _install_operational_strategy,
    _persist_lifecycle,
    _ownership_inventory,
    _assert_database_integrity,
    durable_claims,
)

import test_quarantine_integration as quarantine
import test_remediation_integration as remediation
import test_verification_binding as verification

from backend.app.core.assessment_policy import (
    LaboratoryAssessmentPolicy,
    SoftwareReference,
)
from backend.app.core.assessment_integration import (
    authorize_operational_verification,
)
from backend.app.core.verification_authority import (
    TrustedVerifier,
)
from backend.app.core.verification_binding import (
    VerificationPolicyBinding,
)
from backend.app.core.reintegration_policy import (
    authorize_operational_reintegration,
)
from backend.app.core.reintegration_execution import (
    authorize_operational_reintegration_execution,
)
from backend.app.core.acrr_monitoring import (
    ACRRMonitoringReader,
)

import test_assessment_integration as assessment_integration
import test_reintegration_policy as reintegration_policy
import test_reintegration_execution as reintegration_execution
import test_reintegration_integration as reintegration_integration


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_continuous_laboratory_recovery(
    tmp_path,
    monkeypatch,
    formation,
):
    database_path = tmp_path / "continuous.sqlite3"

    store = EventStore(database_path)

    manager = ComponentManager(event_store=store)

    common = {
        "layer_id": 1,
        "formation": Formation(formation),
        "function": "external_perimeter_defense",
        "config_verified": True,
    }

    manager.register_many([
        SecurityComponent(
            component_id="active",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.COMPROMISED,
            **common,
        ),
        SecurityComponent(
            component_id="target",
            role=ComponentRole.STANDBY,
            status=ComponentStatus.HEALTHY,
            standby_for="active",
            **common,
        ),
    ])

    engine = ASLFREngine(manager)

    promoted = engine.failover(
        "active",
        health_check=lambda component: True,
    )

    assert promoted.component_id == "target"

    recoveries = store.get_recovery_records()

    assert len(recoveries) == 1

    recovery = recoveries[0]

    assert recovery["state"] == "COMPLETED"
    assert recovery["active_component_id"] == "active"
    assert recovery["standby_component_id"] == "target"

    assert durable_claims(store) == []

    with closing(store._connect()) as connection:

        _install_operational_strategy(
            connection,
            formation,
        )

        components = {
            row["component_id"]: dict(row)
            for row in connection.execute(
                "SELECT * FROM security_components"
            )
        }

        original = components["active"]
        replacement = components["target"]

        assert original["status"] == "fenced"
        assert original["role"] == "standby"
        assert replacement["role"] == "active"

        context = TrustGenerationContext(
            component_id="active",
            active_component_id="target",
            formation=formation,
            layer_id=1,
            function=common["function"],
            component_generation=(
                original["component_generation"]
            ),
            active_component_generation=(
                replacement["component_generation"]
            ),
            strategy_generation=1,
            active_strategy_id="strategy",
            strategy_configuration_digest="a" * 64,
            policy_version="policy-v1",
        )

        now = datetime.now(timezone.utc)

        record = RemediationRecord(
            remediation_id="continuous-remediation",
            recovery_id=recovery["recovery_id"],
            component_id=context.component_id,
            active_component_id=context.active_component_id,
            formation=formation,
            layer_id=1,
            function=context.function,
            state=RemediationState.PREPARED,
            component_generation=context.component_generation,
            active_component_generation=(
                context.active_component_generation
            ),
            strategy_generation=context.strategy_generation,
            policy_version=context.policy_version,
            reason="Controlled continuous lifecycle regression",
            created_at=now,
            updated_at=now,
        )

        assert store.create_remediation_record(
            record,
            context,
            actor_id="laboratory-test-operator",
        ) is True

        assert store.get_remediation_record(
            record.remediation_id
        ) == record

        assert store.get_operation_restrictions(
            record.component_id
        ) == {record.component_id}

        before = _ownership_inventory(connection)

        # Reuse the accepted quarantine fixture's policy
        # construction against this actual durable recovery.
        # Do not permit creation of a second recovery.

        monkeypatch.setattr(
            quarantine,
            "_prepare_retrieval_fixture",
            lambda database: (connection, store),
        )

        # The existing fixture looks up a fixed test identity.
        # Translate only this fixture lookup, never production
        # authorization or persistence validation.

        original_get = store.get_remediation_record

        def fixture_get(identity):
            if identity == "retrieval-test":
                identity = record.remediation_id
            return original_get(identity)

        monkeypatch.setattr(
            store,
            "get_remediation_record",
            fixture_get,
        )

        case = quarantine.integration_case.__wrapped__(
            (connection, formation)
        )

        assert case["record"] == record
        assert case["store"] is store
        assert case["connection"] is connection

        connection.execute("BEGIN IMMEDIATE")

        try:
            quarantine.validate_context(case)

            receipt = quarantine.execute_simulation(case)

            observation = quarantine.observe(
                case,
                receipt,
            )

            assert observation is not None

            assert _ownership_inventory(
                connection
            ) == before

            record = _persist_lifecycle(
                store,
                connection,
                record,
                sequence=1,
                target=RemediationState.QUARANTINED,
            )

            connection.commit()

        except BaseException:
            connection.rollback()
            raise

        assert record.state is RemediationState.QUARANTINED

        # Laboratory persistence is explicitly exercised
        # under the test harness, not inferred as operational
        # authority from the simulation receipt.

        monkeypatch.setattr(
            remediation,
            "_prepare_retrieval_fixture",
            lambda database: (connection, store),
        )

        def existing_quarantine(
            supplied_connection,
            supplied_store,
            supplied_record,
            count,
        ):
            assert supplied_connection is connection
            assert supplied_store is store
            assert supplied_record == record
            assert count == 1

            assert record.state is (
                RemediationState.QUARANTINED
            )

            return record

        monkeypatch.setattr(
            remediation,
            "_advance_reconciliation_fixture",
            existing_quarantine,
        )

        remediation_case = (
            remediation.durable_remediation_case.__wrapped__(
                (connection, formation),
                tmp_path,
            )
        )

        record = remediation_case["record"]

        assert record.state is (
            RemediationState.EVIDENCE_PRESERVED
        )

        assert record.recovery_id == recovery["recovery_id"]
        assert record.remediation_id == "continuous-remediation"

        connection.execute("BEGIN IMMEDIATE")

        try:
            remediation.validate_context(remediation_case)

            receipt = remediation.apply(
                remediation_case,
                remediation_case["plan"],
            )

            observation = remediation.observe(
                remediation_case,
                receipt,
            )

            assert observation is not None

            record = _persist_lifecycle(
                store,
                connection,
                record,
                sequence=3,
                target=RemediationState.REMEDIATING,
            )

            record = _persist_lifecycle(
                store,
                connection,
                record,
                sequence=4,
                target=RemediationState.VERIFYING,
            )

            connection.commit()

        except BaseException:
            connection.rollback()
            raise

        assert record.state is RemediationState.VERIFYING

        monkeypatch.setattr(
            verification,
            "_prepare_evidence_persistence_fixture",
            lambda database: (
                connection,
                store,
                record,
            ),
        )

        verification_case = (
            verification.binding_case.__wrapped__(
                (connection, formation)
            )
        )

        assert verification_case["record"] == record

        artifacts = verification.install_complete_run(
            verification_case
        )

        connection.execute("BEGIN IMMEDIATE")

        try:
            evidence = verification.validate_run(
                verification_case,
                artifacts,
            )

            assert len(evidence) == 6

            assert {
                item.verification_type for item in evidence
            } == set(VerificationType)

            assert all(
                item.result is VerificationOutcome.PASSED
                for item in evidence
            )

            assert all(
                item.remediation_id == record.remediation_id
                for item in evidence
            )

            connection.commit()

        except BaseException:
            connection.rollback()
            raise


        # Bind the independent laboratory assessment to the
        # actual remediation receipt and durable VERIFYING record.

        remediation_plan = remediation_case["plan"]

        remediation_observation = observation

        assert record.state is RemediationState.VERIFYING

        assert remediation_observation.remediation_id == (
            record.remediation_id
        )

        assert remediation_observation.plan_id == (
            remediation_plan.plan_id
        )

        actors = frozenset({
            remediation_observation.executor_id,
            remediation_observation.observer_id,
        })

        binding = VerificationPolicyBinding(
            deployment_id=remediation_plan.deployment_id,
            policy_version=record.policy_version,
            component_id=record.component_id,
            configuration_digest=(
                remediation_plan.approved_configuration_digest
            ),
            conflicting_principal_ids=actors,
        )

        laboratory_policy = LaboratoryAssessmentPolicy(
            binding=binding,
            target=remediation_plan.target,
            software_references=(
                SoftwareReference(
                    "synthetic-library",
                    "a" * 64,
                ),
            ),
            required_credential_ids=frozenset({
                "synthetic-credential",
            }),
            required_health_checks=frozenset({
                "synthetic-health",
            }),
            required_security_checks=frozenset({
                "synthetic-security",
            }),
            remediation_actor_ids=actors,
        )

        verifier = TrustedVerifier(
            verifier_id="independent-laboratory-verifier",
            principal_id="independent-laboratory-principal",
            controlled_component_ids=frozenset(),
            allowed_categories=frozenset(VerificationType),
            allowed_formations=frozenset({
                record.formation,
            }),
            allowed_layers=frozenset({
                record.layer_id,
            }),
        )

        assessment_case = assessment_integration.provision({
            **remediation_case,
            "record": record,
            "context": context,
            "assessment_policy": laboratory_policy,
            "remediation_plan": remediation_plan,
            "observation": remediation_observation,
            "verifier": verifier,
            "assessment_time": datetime.now(timezone.utc),
        })

        assessment, submissions = (
            assessment_integration.complete(
                assessment_case
            )
        )

        assert assessment.remediation_id == (
            record.remediation_id
        )

        assert assessment.recovery_id == (
            record.recovery_id
        )

        assert len(submissions) == 6

        assert {
            submission.result.category
            for submission in submissions
        } == set(VerificationType)

        connection.execute("BEGIN IMMEDIATE")

        try:

            laboratory_run = assessment_integration.durable_run(
                assessment_case,
                assessment,
                submissions,
            )

            assert len(laboratory_run.result_ids) == 6

            with pytest.raises(PermissionError):

                authorize_operational_verification(
                    laboratory_run
                )

            connection.commit()

        except BaseException:

            connection.rollback()

            raise

        # Use the same authenticated laboratory submissions
        # in the independent reintegration approval fixture.

        def existing_complete(supplied_case):

            assert supplied_case["record"] == record

            assert supplied_case["remediation_plan"] == (
                remediation_plan
            )

            assert supplied_case["observation"] == (
                remediation_observation
            )

            return assessment, submissions

        monkeypatch.setattr(
            reintegration_policy,
            "complete",
            existing_complete,
        )

        prepared_reintegration = (
            reintegration_policy.reintegration_case.__wrapped__(
                assessment_case
            )
        )

        reintegration_case = (
            reintegration_execution.execution_case.__wrapped__(
                prepared_reintegration
            )
        )

        reintegration_case["authorization"] = (
            reintegration_execution.authorization(
                reintegration_case
            )
        )

        reintegration_case["reintegration_before"] = (
            reintegration_case[
                "reintegration_adapter"
            ].snapshot()
        )

        reintegration_plan = reintegration_case["plan"]

        approval = reintegration_case["authorization"]

        assert reintegration_case["record"] == record

        assert reintegration_case["store"] is store

        assert (
            reintegration_case["connection"]
            is connection
        )

        from test_operation_ownership import (
            _evidence_persistence_inventory,
        )

        durable_before_reintegration = (
            _evidence_persistence_inventory(connection)
        )

        connection.execute("BEGIN IMMEDIATE")

        try:

            authenticated_approval = (
                reintegration_integration.validate_context(
                    reintegration_case
                )
            )

            assert authenticated_approval == approval

            reintegration_receipt = (
                reintegration_execution.execute(
                    reintegration_case,
                    approval,
                )
            )

            reintegration_result = (
                reintegration_integration.validate_result(
                    reintegration_case,
                    reintegration_receipt,
                )
            )

            assert reintegration_result is not None

            with pytest.raises(PermissionError):

                authorize_operational_reintegration(
                    reintegration_plan
                )

            for artifact in (
                approval,
                reintegration_receipt,
            ):

                with pytest.raises(PermissionError):

                    authorize_operational_reintegration_execution(
                        artifact
                    )

            assert (
                _evidence_persistence_inventory(connection)
                == durable_before_reintegration
            )

            connection.commit()

        except BaseException:

            connection.rollback()

            raise

        assert record.state is RemediationState.VERIFYING

        assert store.get_remediation_record(
            record.remediation_id
        ) == record

        assert store.get_operation_restrictions(
            record.component_id
        ) == {record.component_id}

        assert len(durable_claims(store)) == 1

        persisted_target = connection.execute(
            """
            SELECT role, status, config_verified,
                   standby_for, component_generation
            FROM security_components
            WHERE component_id = ?
            """,
            (record.component_id,),
        ).fetchone()

        assert persisted_target["role"] == "standby"
        assert persisted_target["status"] == "fenced"
        assert persisted_target["config_verified"] == 0

        assert persisted_target["standby_for"] == (
            record.active_component_id
        )

        assert persisted_target["component_generation"] == (
            record.component_generation
        )

        print(
            "Authenticated laboratory assessment:",
            formation,
            "| categories: 6/6",
        )

        print(
            "Laboratory approval and reintegration:",
            formation,
            "| validated",
        )

        print(
            "Operational trust restoration:",
            formation,
            "| DENIED",
        )

        # Restore the original instance method before
        # checking the actual persisted identities.
        monkeypatch.setattr(
            store,
            "get_remediation_record",
            original_get,
        )

        history = store.get_remediation_history(
            record.remediation_id
        )

        assert [
            item["new_state"] for item in history
        ] == [
            "PREPARED",
            "QUARANTINED",
            "EVIDENCE_PRESERVED",
            "REMEDIATING",
            "VERIFYING",
        ]

        assert store.get_recovery_records() == recoveries

        assert store.get_operation_restrictions(
            record.component_id
        ) == {record.component_id}

        after = _ownership_inventory(connection)

        for table in (
            "security_components",
            "recovery_journal",
            "component_operation_claims",
            "defensive_strategy_revisions",
        ):
            assert after[table] == before[table]

        _assert_database_integrity(connection)

    reopened = EventStore(database_path)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == record

    assert len(reopened.get_verification_evidence(
        record.remediation_id
    )) == 6

    assert reopened.get_operation_restrictions(
        record.component_id
    ) == {record.component_id}

    assert len(reopened.get_recovery_records()) == 1


    # Verify that historical monitoring can observe the actual
    # persisted lifecycle without promoting laboratory results
    # into operational authentication or authorization claims.

    monitoring_reader = ACRRMonitoringReader(reopened)

    from hashlib import sha256

    database_before_monitoring = sha256(
        database_path.read_bytes()
    ).hexdigest()

    snapshot = monitoring_reader.snapshot()

    assert sha256(
        database_path.read_bytes()
    ).hexdigest() == database_before_monitoring

    assert snapshot["read_only"] is True

    assert snapshot["operational_authorization"] is False

    assert snapshot[
        "evidence_authentication_performed"
    ] is False

    assert snapshot[
        "approval_authentication_performed"
    ] is False

    assert snapshot["classification"] == "HISTORICAL_MONITORING"

    assert snapshot["available_sources"] == 4
    assert snapshot["total_sources"] == 5

    sources = snapshot["sources"]

    assert set(sources) == {
        "remediations",
        "verification_evidence",
        "approvals",
        "ownership",
        "orchestration",
    }

    for name in (
        "remediations",
        "verification_evidence",
        "approvals",
        "ownership",
    ):

        assert sources[name]["status"] == "available", sources[name]

    remediation_data = sources["remediations"]["data"]

    assert remediation_data["total"] == 1

    assert remediation_data[
        "unresolved"
    ] == 1

    monitored_record = remediation_data["records"][0]

    assert monitored_record["remediation_id"] == (
        record.remediation_id
    )

    assert monitored_record["recovery_id"] == (
        record.recovery_id
    )

    assert monitored_record["state"] == "VERIFYING"

    assert monitored_record["terminal"] is False

    assert monitored_record["lifecycle_sequence"] == 5

    assert remediation_data["state_counts"]["VERIFYING"] == 1

    evidence_data = sources[
        "verification_evidence"
    ]["data"]

    assert evidence_data["total"] == 6

    assert len(evidence_data["records"]) == 6

    assert {
        item["verification_type"]
        for item in evidence_data["records"]
    } == {
        category.value
        for category in VerificationType
    }

    assert evidence_data["outcome_counts"]["PASSED"] == 6

    assert all(
        item["remediation_id"] == record.remediation_id
        and item["authentication_established"] is False
        and item["authorization_established"] is False
        for item in evidence_data["records"]
    )

    assert sources["ownership"]["data"][
        "unresolved_remediations"
    ] == 1

    assert sources["approvals"]["data"]["total"] == 0

    assert sources["approvals"]["data"]["records"] == []

    ownership_records = sources["ownership"]["data"]["records"]

    assert len(ownership_records) == 1

    assert ownership_records[0]["remediation_id"] == (
        record.remediation_id
    )

    assert ownership_records[0]["component_id"] == (
        record.component_id
    )

    assert ownership_records[0]["claim_validation"] == (
        "STRUCTURALLY_VALID"
    )

    assert sources["orchestration"] == {
        "status": "unavailable",
        "data": None,
        "error": "LABORATORY_JOURNAL_NOT_CONFIGURED",
    }

    print(
        "Persistent historical monitoring:",
        formation,
        "| verified",
    )

    print(
        "Continuous laboratory recovery verified:",
        formation,
        "| final durable state:",
        record.state.value,
        "| operational trust restoration: NOT AUTHORIZED",
    )
