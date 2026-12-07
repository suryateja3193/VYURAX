"""Layer 1 dashboard static and JavaScript contract regression."""

import json
import re
import shutil
import subprocess

from pathlib import Path
from html.parser import HTMLParser

import pytest


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "frontend/index.html"

DOMAINS = [
    "HEALTH", "SURICATA", "FIREWALL",
    "THREAT", "ASLFR", "CADR", "ACRR",
]

AUTHORITY_FIELDS = [
    "evidence_authenticated",
    "operational_status_verified",
    "laboratory_isolation_verified",
    "operational_execution_authorized",
    "automatic_recovery_authorized",
    "automatic_rotation_authorized",
    "automatic_remediation_authorized",
    "firewall_mutation_authorized",
    "sensor_execution_authorized",
    "trust_restoration_authorized",
    "reintegration_authorized",
]


def source():
    return DASHBOARD.read_text(encoding="utf-8")


class Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []
        self.external = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)

        if attributes.get("id"):
            self.ids.append(attributes["id"])

        if tag == "a":
            self.links.append(attributes.get("href", ""))

        for key in ("src", "href"):
            value = attributes.get(key, "")

            if value.startswith(("http://", "https://", "//")):
                self.external.append(value)


def parser():
    result = Parser()
    result.feed(source())
    result.close()
    return result


def scripts():
    return re.findall(
        r"<script(?:\s[^>]*)?>(.*?)</script>",
        source(),
        flags=re.DOTALL,
    )


def layer1_script():
    script = "\n".join(scripts())

    start = script.index("const LAYER1_DOMAINS")
    end = script.index(
        "function clearProtectedMonitoring(message)",
        start,
    )

    return script[start:end]


@pytest.mark.parametrize("section", [
    "overview", "architecture", "components",
    "formations", "aslfr", "cadr", "acrr",
    "events", "firewall-audit", "diagnostics",
    "layer1-monitoring",
])
def test_navigation_and_section_preserved(section):
    result = parser()

    assert section in result.ids
    assert f"#{section}" in result.links


@pytest.mark.parametrize("identity", [
    "layer1Status",
    "layer1Components",
    "layer1Observations",
    "layer1Authenticated",
    "layer1Formations",
    "layer1-heading",
])
def test_layer1_static_ids(identity):
    assert parser().ids.count(identity) == 1


def test_unique_dashboard_ids():
    ids = parser().ids

    assert len(ids) == len(set(ids))


def test_no_external_resources():
    assert parser().external == []


def test_existing_authenticated_fetch_reused():
    assert '["layer1", renderLayer1]' in source()
    assert "fetchSection(name, collectionKey)" in source()
    assert '"X-API-Key": apiKey' in source()
    assert 'method: "GET"' in source()


def test_authentication_failure_clears_layer1():
    document = source()

    start = document.index(
        "function clearProtectedMonitoring(message)"
    )

    end = document.index(
        "let dashboardRefreshInProgress",
        start,
    )

    assert "clearLayer1(message);" in document[start:end]


def test_rendering_failure_isolated():
    assert (
        'clearLayer1("Invalid Layer 1 monitoring response.");'
        in source()
    )


def test_endpoint_failure_isolated():
    assert (
        'clearLayer1("Layer 1 endpoint unavailable.");'
        in source()
    )


@pytest.mark.parametrize("forbidden", [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "localStorage",
    "sessionStorage",
])
def test_new_renderer_avoids_unsafe_interfaces(forbidden):
    assert forbidden not in layer1_script()


def test_new_renderer_uses_text_content():
    assert "element.textContent = text" in layer1_script()


def test_read_only_disclaimer():
    assert "ADVISORY ONLY" in source()
    assert "Evidence consistency is not authenticated operational health." in source()
    assert "Laboratory isolation is not verified." in source()


def test_existing_radial_visualization_preserved():
    assert "radial-orbit primary" in source()
    assert "radial-orbit secondary" in source()


def test_reduced_motion_preserved():
    assert "prefers-reduced-motion: reduce" in source()


@pytest.mark.parametrize("width", [480, 760, 860, 1100])
def test_responsive_breakpoints_preserved(width):
    assert f"max-width: {width}px" in source()


def test_full_javascript_syntax():
    assert shutil.which("node") is not None
    result = subprocess.run(
        ["node", "--check"],
        input="\n".join(scripts()),
        text=True,
        capture_output=True,
    )

    assert result.returncode == 0, result.stderr


def boundary():
    return {
        key: False for key in AUTHORITY_FIELDS
    }


def fixture_snapshot():
    ids = [
        f"L1-{formation}-{role}"
        for formation in ("PRIMARY", "SECONDARY")
        for role in ("ACTIVE", "STANDBY")
    ]

    components = []

    for identity in ids:
        formation = identity.split("-")[1].lower()
        role = identity.split("-")[2].lower()

        components.append({
            "component_id": identity,
            "formation": formation,
            "layer_id": 1,
            "role": role,
            "component_generation": 10,
            "error": None,
            "observations": {
                "schema_version": 1,
                "scope": "READ_ONLY_ADVISORY",
                "component_id": identity,
                "formation": formation,
                "layer_id": 1,
                "component_generation": 10,
                "evaluated_at": "2026-01-01T00:00:00Z",
                "max_age_microseconds": 300000000,
                "complete": False,
                "state": "INDETERMINATE",
                "contains_synthetic_evidence": False,
                "missing_domains": DOMAINS.copy(),
                "domains": [
                    {
                        "domain": domain,
                        "state": "INDETERMINATE",
                        "present": False,
                        "origin": None,
                        "observed_at": None,
                        "observation_id": None,
                    }
                    for domain in DOMAINS
                ],
                **boundary(),
            },
        })

    return {
        "schema_version": 1,
        "classification": "LAYER1_ADVISORY_MONITORING",
        "snapshot_type": "best_effort",
        "atomic": False,
        "read_only": True,
        "collected_at": "2026-01-01T00:00:00Z",
        "provider_configured": False,
        "status": "not_configured",
        "required_domains": DOMAINS.copy(),
        "expected_components": 4,
        "observed_components": 4,
        "missing_component_ids": [],
        "component_inventory_complete": True,
        "components": components,
        **boundary(),
    }


def run_javascript(snapshot, action):
    harness = r"""
const assert = require("node:assert/strict");

class Element {
    constructor(tag) {
        this.tag = tag;
        this.children = [];
        this.textContent = "";
        this.className = "";
    }

    appendChild(child) {
        this.children.push(child);
        return child;
    }

    replaceChildren(...children) {
        this.children = children;
    }
}

const elements = new Map();

function $(id) {
    if (!elements.has(id)) {
        elements.set(id, new Element("div"));
    }

    return elements.get(id);
}

const document = {
    createElement(tag) {
        return new Element(tag);
    },
    createDocumentFragment() {
        return new Element("fragment");
    }
};

function flatten(element) {
    return element.textContent + " " +
        element.children.map(flatten).join(" ");
}
"""

    program = (
        harness
        + "\n"
        + layer1_script()
        + "\nconst fixture = "
        + json.dumps(snapshot)
        + ";\n"
        + action
    )

    result = subprocess.run(
        ["node", "-"],
        input=program,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr


def test_default_dashboard_rendering():
    run_javascript(
        fixture_snapshot(),
        r"""
renderLayer1(fixture);

assert.equal($("layer1Components").textContent, "4");
assert.equal($("layer1Observations").textContent, "0");
assert.equal($("layer1Authenticated").textContent, "0");

const text = flatten($("layer1Formations"));

assert.ok(text.includes("Chakravyuham"));
assert.ok(text.includes("Chakrashakata"));
assert.ok(text.includes("No observation"));
assert.ok(text.includes("Indeterminate"));
assert.ok(text.includes("Generation: 10"));
assert.ok($("layer1Status").textContent.includes("not configured"));
""",
    )


def test_protected_content_clearing():
    run_javascript(
        fixture_snapshot(),
        r"""
renderLayer1(fixture);
clearLayer1("Authentication failed.");

assert.equal($("layer1Formations").children.length, 0);
assert.equal($("layer1Components").textContent, "—");
assert.equal($("layer1Observations").textContent, "—");
assert.equal($("layer1Authenticated").textContent, "—");
assert.equal($("layer1Status").textContent, "Authentication failed.");
""",
    )


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("nested", [False, True])
def test_authority_assertion_rejected(field, nested):
    snapshot = fixture_snapshot()

    target = (
        snapshot["components"][0]["observations"]
        if nested else snapshot
    )

    target[field] = True

    run_javascript(
        snapshot,
        r"""
assert.throws(() => renderLayer1(fixture));
assert.equal($("layer1Formations").children.length, 0);
""",
    )


@pytest.mark.parametrize("field,value", [
    ("schema_version", 2),
    ("read_only", False),
    ("atomic", True),
    ("provider_configured", "false"),
    ("observed_components", 3),
    ("expected_components", 5),
    ("components", {}),
    ("status", "<img src=x onerror=alert(1)>"),
    ("missing_component_ids", ["unexpected"]),
    ("required_domains", []),
    ("collected_at", "not-a-date"),
])
def test_invalid_top_level_payload_rejected(field, value):
    snapshot = fixture_snapshot()
    snapshot[field] = value

    run_javascript(
        snapshot,
        r"""
assert.throws(() => renderLayer1(fixture));
assert.equal($("layer1Formations").children.length, 0);
""",
    )


@pytest.mark.parametrize("field,value", [
    ("component_id", "<script>alert(1)</script>"),
    ("formation", "other"),
    ("role", "unexpected"),
    ("layer_id", 2),
    ("component_generation", -1),
    ("component_generation", 9007199254740992),
])
def test_invalid_component_payload_rejected(field, value):
    snapshot = fixture_snapshot()
    snapshot["components"][0][field] = value

    run_javascript(
        snapshot,
        "assert.throws(() => renderLayer1(fixture));",
    )


def test_duplicate_component_rejected():
    snapshot = fixture_snapshot()
    snapshot["components"][1] = snapshot["components"][0]

    run_javascript(
        snapshot,
        "assert.throws(() => renderLayer1(fixture));",
    )


def test_duplicate_domain_rejected():
    snapshot = fixture_snapshot()

    domains = snapshot["components"][0]["observations"]["domains"]
    domains[1] = domains[0]

    run_javascript(
        snapshot,
        "assert.throws(() => renderLayer1(fixture));",
    )


def test_cross_generation_evidence_rejected():
    snapshot = fixture_snapshot()

    snapshot["components"][0]["observations"][
        "component_generation"
    ] = 11

    run_javascript(
        snapshot,
        "assert.throws(() => renderLayer1(fixture));",
    )


def test_missing_component_explicit():
    snapshot = fixture_snapshot()

    component = snapshot["components"].pop()
    snapshot["observed_components"] = 3
    snapshot["component_inventory_complete"] = False
    snapshot["missing_component_ids"] = [
        component["component_id"]
    ]
    snapshot["status"] = "partial"

    run_javascript(
        snapshot,
        r"""
renderLayer1(fixture);
assert.equal($("layer1Components").textContent, "3");
assert.ok(flatten($("layer1Formations")).includes(
    "Component inventory unavailable."
));
""",
    )


def test_unavailable_observation_source():
    snapshot = fixture_snapshot()

    snapshot["components"][0]["observations"] = None
    snapshot["components"][0]["error"] = (
        "LAYER1_OBSERVATION_SOURCE_UNAVAILABLE"
    )
    snapshot["status"] = "partial"

    run_javascript(
        snapshot,
        r"""
renderLayer1(fixture);
assert.ok(flatten($("layer1Formations")).includes(
    "Observation source unavailable."
));
""",
    )


@pytest.mark.parametrize("origin", ["SYNTHETIC", "SUPPLIED"])
def test_observation_origin_and_expiration(origin):
    snapshot = fixture_snapshot()
    snapshot["provider_configured"] = True
    snapshot["status"] = "available"

    observation = snapshot["components"][0]["observations"]
    observation["missing_domains"].remove("HEALTH")
    observation["contains_synthetic_evidence"] = (
        origin == "SYNTHETIC"
    )

    observation["domains"][0].update({
        "present": True,
        "state": "EVIDENCE_CONSISTENT",
        "origin": origin,
        "observed_at": "2026-01-01T00:00:00Z",
        "observation_id": "a" * 64,
    })

    run_javascript(
        snapshot,
        r"""
Date.now = () => Date.parse("2026-01-01T00:06:00Z");
renderLayer1(fixture);

const text = flatten($("layer1Formations"));

assert.ok(text.includes("Stale"));
assert.ok(text.includes("Unauthenticated"));
assert.equal($("layer1Observations").textContent, "1");
assert.equal($("layer1Authenticated").textContent, "0");
""",
    )


@pytest.mark.parametrize("state,label", [
    ("EVIDENCE_CONSISTENT", "Evidence consistent"),
    ("BLOCKED", "Blocked"),
    ("DEGRADED", "Degraded"),
    ("STALE", "Stale"),
    ("UNAVAILABLE", "Unavailable"),
    ("INDETERMINATE", "Indeterminate"),
])
def test_observation_state_labels(state, label):
    snapshot = fixture_snapshot()
    snapshot["provider_configured"] = True
    snapshot["status"] = "available"

    observation = snapshot["components"][0]["observations"]
    observation["missing_domains"].remove("HEALTH")

    observation["domains"][0].update({
        "present": True,
        "state": state,
        "origin": "SUPPLIED",
        "observed_at": "2026-01-01T00:00:00Z",
        "observation_id": "b" * 64,
    })

    run_javascript(
        snapshot,
        (
            'Date.now = () => Date.parse("2026-01-01T00:00:01Z");\n'
            "renderLayer1(fixture);\n"
            'assert.ok(flatten($("layer1Formations")).includes('
            + json.dumps(label)
            + "));\n"
        ),
    )


def test_current_role_independent_of_component_identity():
    snapshot = fixture_snapshot()

    snapshot["components"][0]["role"] = "standby"
    snapshot["components"][1]["role"] = "active"

    run_javascript(
        snapshot,
        r"""
renderLayer1(fixture);
function collectComponentCards(element) {
    const matching = element.className === "l1-component"
        ? [element]
        : [];

    return matching.concat(
        element.children.flatMap(collectComponentCards)
    );
}

const cards = collectComponentCards($("layer1Formations"));

assert.equal(cards.length, 4);

const originalActive = cards.find(card =>
    card.children.some(child =>
        child.tag === "strong" &&
        child.textContent === "L1-PRIMARY-ACTIVE"
    )
);

const originalStandby = cards.find(card =>
    card.children.some(child =>
        child.tag === "strong" &&
        child.textContent === "L1-PRIMARY-STANDBY"
    )
);

assert.ok(originalActive);
assert.ok(originalStandby);
assert.notEqual(originalActive, originalStandby);

assert.ok(originalActive.children.some(child =>
    child.tag === "p" &&
    child.textContent === "Current role: STANDBY | Generation: 10"
));

assert.ok(originalStandby.children.some(child =>
    child.tag === "p" &&
    child.textContent === "Current role: ACTIVE | Generation: 10"
));
""",
    )
