"""Permanent trust-generation context and topology regression tests."""

from copy import deepcopy
from dataclasses import asdict, replace, FrozenInstanceError
from hashlib import sha256

import pytest

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.event_store import EventStore

from backend.app.models.acrr_models import MAX_ACRR_GENERATION

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    build_trust_generation_context,
)


MAX = (1 << 63) - 1

DIGEST = sha256(
    b"synthetic-strategy-configuration"
).hexdigest()

TIMESTAMP = "2026-01-01T12:00:00+00:00"


class IntegerSubclass(int):
    pass


class StringSubclass(str):
    pass


@pytest.fixture(params=tuple(Formation))
def formation(request):
    return request.param


@pytest.fixture(params=range(1, 9))
def layer_id(request):
    return request.param


@pytest.fixture(autouse=True)
def prevent_database_access(monkeypatch):

    def forbidden_connection(*args, **kwargs):

        pytest.fail(
            "Trust context validation attempted database access"
        )

    monkeypatch.setattr(
        EventStore,
        "_connect",
        forbidden_connection,
    )


@pytest.fixture
def baseline(formation, layer_id):

    assert MAX_ACRR_GENERATION == MAX

    prefix = f"{formation.value}-L{layer_id}"

    target_id = f"{prefix}-target"

    active_id = f"{prefix}-active"

    function = f"layer-{layer_id}-defense"

    target = SecurityComponent(
        component_id=target_id,
        layer_id=layer_id,
        formation=formation,
        function=function,
        role=ComponentRole.STANDBY,
        status=ComponentStatus.FENCED,
        standby_for=active_id,
        config_verified=False,
        component_generation=5,
    )

    active = SecurityComponent(
        component_id=active_id,
        layer_id=layer_id,
        formation=formation,
        function=function,
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        config_verified=True,
        component_generation=3,
    )

    revision = {
        "formation": formation.value,
        "layer_id": layer_id,
        "strategy_generation": 7,
        "active_strategy_id": "strategy-a",
        "configuration_digest": DIGEST,
        "updated_at": TIMESTAMP,
    }

    expected = TrustGenerationContext(
        component_id=target_id,
        active_component_id=active_id,
        formation=formation.value,
        layer_id=layer_id,
        function=function,
        component_generation=5,
        active_component_generation=3,
        strategy_generation=7,
        active_strategy_id="strategy-a",
        strategy_configuration_digest=DIGEST,
        policy_version="policy-v1",
    )

    return target, active, revision, expected


def checked_build(
    target,
    active,
    revision,
    *,
    policy_version="policy-v1",
):
    """Verify that successful and rejected construction is read-only."""

    before = deepcopy(
        (target, active, revision)
    )

    try:

        return build_trust_generation_context(
            target,
            active,
            revision,
            policy_version=policy_version,
        )

    finally:

        assert (target, active, revision) == before


def opposite_formation(formation):

    return (
        Formation.SECONDARY
        if formation is Formation.PRIMARY
        else Formation.PRIMARY
    )


def different_layer(layer_id):

    return layer_id + 1 if layer_id < 8 else 1


# ==============================================
# 2. VALID CONTEXT CONSTRUCTION
# ==============================================

@pytest.mark.parametrize(
    "mode",
    (
        "ordinary",
        "maximum-generations",
        "zero-component-generations",
        "near-maximum-generations",
        "literal-backslash-identifier",
        "health-responsibility-separation",
    ),
)
def test_valid_trust_generation_context(
    baseline,
    mode,
):

    target, active, revision, expected = baseline

    if mode == "maximum-generations":

        target = replace(
            target,
            component_generation=MAX,
        )

        active = replace(
            active,
            component_generation=MAX,
        )

        revision = {
            **revision,
            "strategy_generation": MAX,
        }

        expected = replace(
            expected,
            component_generation=MAX,
            active_component_generation=MAX,
            strategy_generation=MAX,
        )

    elif mode == "zero-component-generations":

        target = replace(
            target,
            component_generation=0,
        )

        active = replace(
            active,
            component_generation=0,
        )

        revision = {
            **revision,
            "strategy_generation": 1,
        }

        expected = replace(
            expected,
            component_generation=0,
            active_component_generation=0,
            strategy_generation=1,
        )

    elif mode == "near-maximum-generations":

        target = replace(
            target,
            component_generation=MAX - 1,
        )

        active = replace(
            active,
            component_generation=MAX - 1,
        )

        revision = {
            **revision,
            "strategy_generation": MAX - 1,
        }

        expected = replace(
            expected,
            component_generation=MAX - 1,
            active_component_generation=MAX - 1,
            strategy_generation=MAX - 1,
        )

    elif mode == "literal-backslash-identifier":

        identifier = "strategy" + chr(92) + "x00literal"

        revision = {
            **revision,
            "active_strategy_id": identifier,
        }

        expected = replace(
            expected,
            active_strategy_id=identifier,
        )

    elif mode == "health-responsibility-separation":

        # Structural generation consistency is not
        # health eligibility or operational authorization.

        target = replace(
            target,
            status=ComponentStatus.HEALTHY,
            config_verified=True,
        )

        active = replace(
            active,
            status=ComponentStatus.COMPROMISED,
            config_verified=False,
        )

    result = checked_build(
        target,
        active,
        revision,
    )

    assert type(result) is TrustGenerationContext

    assert result == expected


# ==============================================
# 3. INVALID COMPONENT SNAPSHOTS AND TOPOLOGY
# ==============================================

COMPONENT_CASES = (
    ("missing-target", "target component snapshot"),
    ("missing-active", "active component snapshot"),
    ("same-identity", "must be different"),
    ("incorrect-target-role", "target must be a standby"),
    ("incorrect-active-role", "must have the active role"),
    ("incorrect-standby-pointer", "standby relationship mismatch"),
    ("missing-standby-pointer", "standby must identify"),
    ("cross-formation", "formation mismatch"),
    ("cross-layer", "layer mismatch"),
    ("different-function", "function mismatch"),
    ("nul-component-id", "component_id"),
    ("invalid-unicode-function", "valid UTF-8"),
    ("negative-generation", "component_generation"),
    ("overflowing-generation", "component_generation"),
    ("boolean-generation", "component_generation"),
    ("generation-subclass", "component_generation"),
    ("boolean-layer", "layer ID"),
    ("active-with-pointer", "active component cannot declare standby_for"),
    ("nonboolean-trust", "config_verified"),
    ("invalid-status", "invalid component status"),
)


@pytest.mark.parametrize(
    "mode,message",
    COMPONENT_CASES,
)
def test_invalid_component_context_rejected(
    baseline,
    mode,
    message,
):

    target, active, revision, _ = baseline

    if mode == "missing-target":

        target = None

    elif mode == "missing-active":

        active = None

    elif mode == "same-identity":

        target = replace(
            target,
            component_id=active.component_id,
        )

    elif mode == "incorrect-target-role":

        target = replace(
            target,
            role=ComponentRole.ACTIVE,
            standby_for=None,
        )

    elif mode == "incorrect-active-role":

        active = replace(
            active,
            role=ComponentRole.STANDBY,
            standby_for=target.component_id,
        )

    elif mode == "incorrect-standby-pointer":

        target = replace(
            target,
            standby_for="different-active",
        )

    elif mode == "missing-standby-pointer":

        target = replace(
            target,
            standby_for=None,
        )

    elif mode == "cross-formation":

        active = replace(
            active,
            formation=opposite_formation(
                active.formation
            ),
        )

    elif mode == "cross-layer":

        active = replace(
            active,
            layer_id=different_layer(
                active.layer_id
            ),
        )

    elif mode == "different-function":

        active = replace(
            active,
            function="different-function",
        )

    elif mode == "nul-component-id":

        target = replace(
            target,
            component_id="target" + chr(0) + "id",
        )

    elif mode == "invalid-unicode-function":

        target = replace(
            target,
            function=chr(0xD800),
        )

    elif mode == "negative-generation":

        target = replace(
            target,
            component_generation=-1,
        )

    elif mode == "overflowing-generation":

        active = replace(
            active,
            component_generation=MAX + 1,
        )

    elif mode == "boolean-generation":

        target = replace(
            target,
            component_generation=True,
        )

    elif mode == "generation-subclass":

        active = replace(
            active,
            component_generation=IntegerSubclass(3),
        )

    elif mode == "boolean-layer":

        target = replace(
            target,
            layer_id=True,
        )

    elif mode == "active-with-pointer":

        active = replace(
            active,
            standby_for=target.component_id,
        )

    elif mode == "nonboolean-trust":

        active = replace(
            active,
            config_verified=1,
        )

    elif mode == "invalid-status":

        target = replace(
            target,
            status="fenced",
        )

    else:

        raise AssertionError(mode)

    with pytest.raises(
        ValueError,
        match=f"(?i){message}",
    ):

        checked_build(
            target,
            active,
            revision,
        )


# ==============================================
# 4. INVALID STRATEGY REVISION SNAPSHOTS
# ==============================================

STRATEGY_CASES = (
    ("missing-revision", "strategy revision is missing"),
    ("invalid-revision-type", "strategy revision dictionary"),
    ("missing-field", "revision fields"),
    ("extra-field", "revision fields"),
    ("wrong-formation", "formation mismatch"),
    ("wrong-layer", "layer mismatch"),
    ("initial-unknown-binding", "strategy binding is unknown"),
    ("invalidated-binding", "strategy binding is unknown"),
    ("generation-zero-binding", "generation zero cannot contain"),
    ("incomplete-binding", "both be present or both be absent"),
    ("invalid-digest", "lowercase hexadecimal"),
    ("nul-strategy-id", "active_strategy_id"),
    ("invalid-utc-timestamp", "timezone-aware UTC"),
    ("boolean-generation", "strategy_generation"),
    ("overflowing-generation", "strategy_generation"),
    ("generation-subclass", "strategy_generation"),
    ("invalid-unicode-strategy-id", "valid UTF-8"),
)


@pytest.mark.parametrize(
    "mode,message",
    STRATEGY_CASES,
)
def test_invalid_strategy_context_rejected(
    baseline,
    mode,
    message,
):

    target, active, revision, _ = baseline

    revision = dict(revision)

    if mode == "missing-revision":

        revision = None

    elif mode == "invalid-revision-type":

        revision = []

    elif mode == "missing-field":

        del revision["updated_at"]

    elif mode == "extra-field":

        revision["unexpected"] = True

    elif mode == "wrong-formation":

        revision["formation"] = opposite_formation(
            target.formation
        ).value

    elif mode == "wrong-layer":

        revision["layer_id"] = different_layer(
            target.layer_id
        )

    elif mode in (
        "initial-unknown-binding",
        "invalidated-binding",
    ):

        revision.update(
            strategy_generation=(
                0
                if mode == "initial-unknown-binding"
                else 8
            ),
            active_strategy_id=None,
            configuration_digest=None,
        )

    elif mode == "generation-zero-binding":

        revision["strategy_generation"] = 0

    elif mode == "incomplete-binding":

        revision["active_strategy_id"] = None

    elif mode == "invalid-digest":

        revision["configuration_digest"] = "G" * 64

    elif mode == "nul-strategy-id":

        revision["active_strategy_id"] = (
            "strategy" + chr(0)
        )

    elif mode == "invalid-utc-timestamp":

        revision["updated_at"] = "2026-01-01T12:00:00"

    elif mode == "boolean-generation":

        revision["strategy_generation"] = True

    elif mode == "overflowing-generation":

        revision["strategy_generation"] = MAX + 1

    elif mode == "generation-subclass":

        revision["strategy_generation"] = IntegerSubclass(7)

    elif mode == "invalid-unicode-strategy-id":

        revision["active_strategy_id"] = chr(0xD800)

    else:

        raise AssertionError(mode)

    with pytest.raises(
        ValueError,
        match=f"(?i){message}",
    ):

        checked_build(
            target,
            active,
            revision,
        )


# ==============================================
# 5. INVALID DIRECT CONTEXT CONSTRUCTION
# ==============================================

DIRECT_CASES = (
    ("component_id", "target" + chr(0), "component_id"),
    ("active_component_id", chr(0xD800), "active_component_id"),
    ("component_id", "same-as-active", "must be different"),
    ("formation", "formation-enum", "trust-context formation"),
    ("layer_id", True, "trust-context layer_id"),
    ("layer_id", 9, "trust-context layer_id"),
    ("function", " function ", "function"),
    ("component_generation", False, "component_generation"),
    ("active_component_generation", MAX + 1, "active_component_generation"),
    ("strategy_generation", 0, "established strategy generation"),
    ("strategy_generation", -1, "strategy_generation"),
    ("active_strategy_id", " ", "active_strategy_id"),
    ("strategy_configuration_digest", "A" * 64, "strategy_configuration_digest"),
    ("policy_version", "", "policy_version"),
    ("policy_version", StringSubclass("policy-v1"), "policy_version"),
    ("policy_version", "policy" + chr(0), "policy_version"),
)


@pytest.mark.parametrize(
    "field,value,message",
    [
        pytest.param(
            field,
            value,
            message,
            id=f"{index:02d}-{field}",
        )
        for index, (field, value, message) in enumerate(
            DIRECT_CASES,
            start=1,
        )
    ],
)
def test_direct_context_rejects_invalid_values(
    baseline,
    field,
    value,
    message,
):

    target, _, _, context = baseline

    before = asdict(context)

    if field == "component_id" and value == "same-as-active":

        value = context.active_component_id

    elif field == "formation" and value == "formation-enum":

        value = target.formation

    with pytest.raises(
        ValueError,
        match=f"(?i){message}",
    ):

        replace(
            context,
            **{field: value},
        )

    assert asdict(context) == before


# ==============================================
# 6. INVALID POLICY ARGUMENTS
# ==============================================

@pytest.mark.parametrize(
    "policy_version",
    (
        pytest.param(None, id="missing-policy"),
        pytest.param(
            "policy" + chr(0),
            id="nul-policy",
        ),
    ),
)
def test_invalid_policy_argument_rejected(
    baseline,
    policy_version,
):

    target, active, revision, _ = baseline

    with pytest.raises(
        ValueError,
        match="policy_version",
    ):

        checked_build(
            target,
            active,
            revision,
            policy_version=policy_version,
        )


# ==============================================
# 7. IMMUTABILITY AND SNAPSHOT DETACHMENT
# ==============================================

def test_context_is_immutable_and_detached(
    baseline,
):

    target, active, revision, expected = baseline

    target_before = asdict(target)

    active_before = asdict(active)

    revision_before = dict(revision)

    context = checked_build(
        target,
        active,
        revision,
    )

    assert context == expected

    assert asdict(target) == target_before

    assert asdict(active) == active_before

    assert revision == revision_before

    assert target.status is ComponentStatus.FENCED

    assert target.config_verified is False

    assert active.status is ComponentStatus.HEALTHY

    assert active.config_verified is True

    context_before = asdict(context)

    for field, value in (
        ("component_generation", 999),
        ("active_component_generation", 999),
        ("strategy_generation", 999),
        ("component_id", "modified-target"),
        ("policy_version", "modified-policy"),
    ):

        with pytest.raises(FrozenInstanceError):

            setattr(context, field, value)

    assert asdict(context) == context_before

    # Subsequent caller-side snapshot modifications must
    # not alter a previously constructed context.

    target.component_generation = 999

    target.component_id = "locally-modified-target"

    active.component_generation = 999

    revision["strategy_generation"] = 999

    revision["active_strategy_id"] = "modified-strategy"

    assert asdict(context) == context_before
