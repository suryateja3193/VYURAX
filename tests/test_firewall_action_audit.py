import sqlite3
import pytest

from backend.app.core.event_store import EventStore

@pytest.fixture
def event_store(tmp_path):
    database_path = tmp_path / "vyurax_firewall_audit.db"
    return EventStore(database_path)

def create_proposal(event_store, action_id="firewall-action-001"):
    return event_store.create_firewall_action_record(
        action_id=action_id,
        action="BLOCK_HOST",
        target_ip="192.0.2.10",
        formation="primary",
        component_id="L1-PRIMARY-ACTIVE",
        policy_id="layer1-host-block",
        details="Test host block proposal",
    )


def test_create_firewall_action_proposal(event_store):
    assert create_proposal(event_store) is True

    history = event_store.get_firewall_action_history(
        "firewall-action-001"
    )

    assert len(history) == 1
    assert history[0]["state"] == "PROPOSED"
    assert history[0]["action"] == "BLOCK_HOST"
    assert history[0]["target_ip"] == "192.0.2.10"
    assert history[0]["formation"] == "primary"
    assert history[0]["component_id"] == "L1-PRIMARY-ACTIVE"
    assert history[0]["layer_id"] == 1


def test_human_operator_is_required_for_approval(event_store):
    create_proposal(event_store)

    with pytest.raises(ValueError):
        event_store.append_firewall_action_transition(
            "firewall-action-001",
            "APPROVED",
        )

    assert len(
        event_store.get_firewall_action_history(
            "firewall-action-001"
        )
    ) == 1


def test_firewall_action_lifecycle_is_append_only(event_store):
    create_proposal(event_store)

    assert event_store.append_firewall_action_transition(
        "firewall-action-001",
        "APPROVED",
        operator_id="human-operator-001",
    ) is True

    assert event_store.append_firewall_action_transition(
        "firewall-action-001",
        "APPLIED",
        details="Simulated backend application",
    ) is True

    assert event_store.append_firewall_action_transition(
        "firewall-action-001",
        "ROLLED_BACK",
        details="Simulated block removal",
    ) is True

    history = event_store.get_firewall_action_history(
        "firewall-action-001"
    )

    assert [record["state"] for record in history] == [
        "PROPOSED",
        "APPROVED",
        "APPLIED",
        "ROLLED_BACK",
    ]

    assert history[1]["operator_id"] == "human-operator-001"


def test_invalid_firewall_transition_is_rejected(event_store):
    create_proposal(event_store)

    with pytest.raises(ValueError):
        event_store.append_firewall_action_transition(
            "firewall-action-001",
            "APPLIED",
        )

    assert len(
        event_store.get_firewall_action_history(
            "firewall-action-001"
        )
    ) == 1


def test_rejected_proposal_requires_human_operator(event_store):
    create_proposal(event_store)

    with pytest.raises(ValueError):
        event_store.append_firewall_action_transition(
            "firewall-action-001",
            "REJECTED",
        )

    assert event_store.append_firewall_action_transition(
        "firewall-action-001",
        "REJECTED",
        operator_id="human-operator-002",
    ) is True


def test_firewall_audit_survives_database_reopening(tmp_path):
    database_path = tmp_path / "firewall_audit.db"

    first_store = EventStore(database_path)
    create_proposal(first_store)

    first_store.append_firewall_action_transition(
        "firewall-action-001",
        "APPROVED",
        operator_id="human-operator-001",
    )

    second_store = EventStore(database_path)

    history = second_store.get_firewall_action_history(
        "firewall-action-001"
    )

    assert [record["state"] for record in history] == [
        "PROPOSED",
        "APPROVED",
    ]


def test_firewall_audit_records_cannot_be_updated_or_deleted(
    event_store,
):
    create_proposal(event_store)

    connection = event_store._connect()

    try:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("""
                UPDATE firewall_action_audit
                SET state = 'APPROVED'
            """)

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("""
                DELETE FROM firewall_action_audit
            """)
    finally:
        connection.close()


@pytest.mark.parametrize(
    "target_ip",
    [
        "",
        "192.0.2.0/24",
        "not-an-ip-address",
        " 192.0.2.10",
    ],
)
def test_firewall_proposal_rejects_invalid_target_ip(
    event_store,
    target_ip,
):
    with pytest.raises(ValueError):
        event_store.create_firewall_action_record(
            action_id="invalid-firewall-action",
            action="BLOCK_HOST",
            target_ip=target_ip,
            formation="primary",
            component_id="L1-PRIMARY-ACTIVE",
            policy_id="layer1-host-block",
        )


def test_firewall_audit_rejects_unknown_action(event_store):
    with pytest.raises(ValueError):
        event_store.create_firewall_action_record(
            action_id="invalid-action",
            action="BLOCK_SUBNET",
            target_ip="192.0.2.10",
            formation="primary",
            component_id="L1-PRIMARY-ACTIVE",
            policy_id="layer1-host-block",
        )

def test_duplicate_firewall_action_proposal_is_rejected(event_store):
    create_proposal(event_store)

    with pytest.raises(ValueError, match="already exists"):
        create_proposal(event_store)

    history = event_store.get_firewall_action_history(
        "firewall-action-001"
    )

    assert len(history) == 1
    assert history[0]["state"] == "PROPOSED"


def test_policy_denial_does_not_require_human_operator(event_store):
    create_proposal(event_store)

    assert event_store.append_firewall_action_transition(
        "firewall-action-001",
        "DENIED",
        details="Policy validation denied the requested action",
    ) is True

    history = event_store.get_firewall_action_history(
        "firewall-action-001"
    )

    assert [record["state"] for record in history] == [
        "PROPOSED",
        "DENIED",
    ]
    assert history[-1]["operator_id"] is None
    assert history[-1]["details"] == (
        "Policy validation denied the requested action"
    )


@pytest.mark.parametrize("next_state", ["APPROVED", "APPLIED"])
def test_denied_firewall_action_is_terminal(
    event_store,
    next_state,
):
    create_proposal(event_store)

    event_store.append_firewall_action_transition(
        "firewall-action-001",
        "DENIED",
        details="Denied by policy",
    )

    with pytest.raises(ValueError, match="Invalid firewall action transition"):
        event_store.append_firewall_action_transition(
            "firewall-action-001",
            next_state,
            operator_id="human-operator-001",
        )

    history = event_store.get_firewall_action_history(
        "firewall-action-001"
    )

    assert [record["state"] for record in history] == [
        "PROPOSED",
        "DENIED",
    ]


def test_denied_firewall_action_is_included_in_state_filter(event_store):
    create_proposal(event_store)

    event_store.append_firewall_action_transition(
        "firewall-action-001",
        "DENIED",
        details="Policy denied the request",
    )

    records = event_store.get_firewall_action_records(
        state="DENIED"
    )

    assert len(records) == 1
    assert records[0]["action_id"] == "firewall-action-001"
    assert records[0]["state"] == "DENIED"

@pytest.mark.parametrize(
    "source_action_id",
    [
        "",
        " ",
        "\t",
        "\n",
        "\r",
        "\v",
        "\f",
        " \t\n\r\v\f ",
    ],
)
def test_removal_trigger_rejects_whitespace_source_action_id(
    event_store,
    source_action_id,
):
    import json

    connection = event_store._connect()

    try:
        details = json.dumps({
            "source_action_id": source_action_id,
        })

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO firewall_action_audit (
                    audit_id,
                    action_id,
                    action,
                    target_ip,
                    formation,
                    component_id,
                    layer_id,
                    policy_id,
                    state,
                    operator_id,
                    details,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "audit-whitespace-test",
                    "removal-whitespace-test",
                    "REMOVE_BLOCK",
                    "192.0.2.10",
                    "primary",
                    "L1-PRIMARY-ACTIVE",
                    1,
                    "layer1-host-block",
                    "PROPOSED",
                    None,
                    details,
                    "2026-11-27T00:00:00+00:00",
                ),
            )
    finally:
        connection.close()
