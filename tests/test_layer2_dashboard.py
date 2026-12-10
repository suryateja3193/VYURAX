"""Permanent Layer 2 dashboard regression."""

import json
import re
import subprocess

from dataclasses import replace
from pathlib import Path
from html.parser import HTMLParser
from types import SimpleNamespace

import pytest

from backend.app.core.layer2_monitoring import Layer2MonitoringReader
from test_layer2_monitoring import components


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "frontend/index.html"


def source():
    return DASHBOARD.read_text(encoding="utf-8")


def renderer():
    text = source()
    start = text.index("const LAYER2_CAPABILITIES =")
    end = text.index(
        "function clearProtectedMonitoring(message)", start
    )
    return text[start:end]


def snapshot():
    return Layer2MonitoringReader(
        SimpleNamespace(components=components())
    ).snapshot()


class Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)

        if data.get("id"):
            self.ids.append(data["id"])

        if tag == "a":
            self.links.append(data.get("href"))


def test_navigation_and_unique_identifiers():
    parser = Parser()
    parser.feed(source())
    assert "#layer2-monitoring" in parser.links
    assert "layer2-monitoring" in parser.ids
    assert len(parser.ids) == len(set(parser.ids))


@pytest.mark.parametrize("identifier", [
    "layer2-heading", "layer2Status", "layer2Components",
    "layer2Zones", "layer2Deny", "layer2Verified",
    "layer2Formations", "layer2Capabilities",
    "layer2ZoneDetails", "layer2Mechanisms",
])
def test_panel_identifiers(identifier):
    parser = Parser()
    parser.feed(source())
    assert parser.ids.count(identifier) == 1


@pytest.mark.parametrize("contract", [
    '["layer2", renderLayer2]',
    '["layer1", renderLayer1]',
    '["acrr", renderACRR]',
    'clearLayer2(message);',
    'clearLayer2("Invalid Layer 2 monitoring response.");',
    'clearLayer2("Layer 2 endpoint unavailable.");',
    '"X-API-Key": apiKey',
    'method: "GET"',
    'cache: "no-store"',
    "collectionKey !== monitoringApiKey",
    "fetchSection(name, collectionKey)",
    "await collectDashboardSnapshot();",
    "setInterval(refreshDashboard, REFRESH_INTERVAL)",
])
def test_authenticated_refresh_contract(contract):
    assert contract in source()


@pytest.mark.parametrize("forbidden", [
    "innerHTML", "outerHTML", "insertAdjacentHTML",
    "document.write", "eval(", "localStorage",
    "sessionStorage", "fetch(", "setInterval(",
])
def test_renderer_security_boundary(forbidden):
    assert forbidden not in renderer()


HARNESS = r"""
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

    replaceChildren() {
        this.children = [];
        this.textContent = "";
    }
}

const elements = new Map();

const $ = id => {
    if (!elements.has(id)) {
        elements.set(id, new Element("div"));
    }
    return elements.get(id);
};

const document = {
    createElement: tag => new Element(tag)
};

function flatten(element) {
    return [
        element.textContent,
        ...element.children.map(flatten)
    ].join(" ");
}
"""


def execute(payload, assertions):
    code = (
        HARNESS + "\n" + renderer() +
        "\nconst fixture = " + json.dumps(payload) + ";\n" +
        'Date.now = () => Date.parse(fixture?.collected_at) + 1000;\n' +
        assertions
    )

    result = subprocess.run(
        ["node", "-"],
        input=code,
        text=True,
        capture_output=True,
        timeout=15,
    )

    assert result.returncode == 0, result.stderr


def test_real_reader_payload_rendering():
    execute(snapshot(), r"""
renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "4 / 4");
assert.equal($("layer2Zones").textContent, "12");
assert.equal($("layer2Deny").textContent, "144");
assert.equal($("layer2Verified").textContent, "0");
assert.equal($("layer2Formations").children.length, 2);
assert.equal($("layer2Capabilities").children.length, 9);
assert.equal($("layer2ZoneDetails").children.length, 12);
assert.equal($("layer2Mechanisms").children.length, 3);
assert.ok(flatten($("layer2Formations")).includes("Chakravyuham"));
assert.ok(flatten($("layer2Formations")).includes("Chakrashakata"));
assert.ok(flatten($("layer2Capabilities")).includes("MISSING"));
assert.ok($("layer2Status").textContent.includes("unverified"));
""")


def test_protected_data_clearing():
    execute(snapshot(), r"""
renderLayer2(fixture);
clearLayer2("Authentication failed.");
assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Verified").textContent, "—");
assert.equal($("layer2Status").textContent, "Authentication failed.");
for (const id of [
    "layer2Formations", "layer2Capabilities",
    "layer2ZoneDetails", "layer2Mechanisms"
]) {
    assert.equal($(id).children.length, 0);
}
""")


@pytest.mark.parametrize("field", [
    "operational_execution_authorized",
    "operational_evidence_authenticated",
    "operational_readiness_verified",
    "live_runtime_verified",
    "live_segmentation_verified",
    "production_readiness_established",
    "automatic_failover_authorized",
    "automatic_rotation_authorized",
    "automatic_remediation_authorized",
    "quarantine_release_authorized",
    "trust_restoration_authorized",
    "firewall_mutation_authorized",
    "independent_evidence_validation",
    "telemetry_live_verified",
    "event_delivery_live_verified",
])
@pytest.mark.parametrize("mode", ["true", "missing"])
def test_authority_escalation_rejected(field, mode):
    payload = snapshot()

    if mode == "true":
        payload[field] = True
    else:
        del payload[field]

    execute(payload, r"""
renderLayer2(fixture);
assert.equal($("layer2Status").textContent,
    "Invalid Layer 2 monitoring response.");
assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Formations").children.length, 0);
""")


@pytest.mark.parametrize("field,value", [
    ("schema_version", 2),
    ("layer_id", 1),
    ("read_only", False),
    ("reference_decision", "ALLOW"),
    ("human_review_required", False),
    ("snapshot_atomic", True),
    ("verified_live_capabilities", 1),
    ("reference_comparison_scope", "UNVERIFIED"),
])
def test_invalid_contract_rejected(field, value):
    payload = snapshot()
    payload[field] = value

    execute(payload, r"""
renderLayer2(fixture);
assert.equal($("layer2Status").textContent,
    "Invalid Layer 2 monitoring response.");
assert.equal($("layer2Capabilities").children.length, 0);
""")


@pytest.mark.parametrize("offset", [-6000, 300000, 900000])
def test_snapshot_time_boundaries(offset):
    execute(snapshot(), (
        'Date.now = () => Date.parse(fixture.collected_at) + '
        + str(offset) + ";\n"
        + r"""
renderLayer2(fixture);
assert.equal($("layer2Status").textContent,
    "Stale or invalid Layer 2 snapshot.");
assert.equal($("layer2Components").textContent, "—");
"""
    ))


def test_duplicate_component_rejected():
    payload = snapshot()
    payload["component_inventory"]["components"][1] = (
        payload["component_inventory"]["components"][0].copy()
    )

    execute(payload, r"""
renderLayer2(fixture);
assert.equal($("layer2Status").textContent,
    "Invalid Layer 2 monitoring response.");
""")


def test_duplicate_capability_rejected():
    payload = snapshot()
    payload["capabilities"][1] = payload["capabilities"][0].copy()

    execute(payload, r"""
renderLayer2(fixture);
assert.equal($("layer2Status").textContent,
    "Invalid Layer 2 monitoring response.");
""")


def test_duplicate_zone_rejected():
    payload = snapshot()
    payload["segmentation"]["zones"][1] = (
        payload["segmentation"]["zones"][0].copy()
    )

    execute(payload, r"""
renderLayer2(fixture);
assert.equal($("layer2Status").textContent,
    "Invalid Layer 2 monitoring response.");
""")


def test_role_not_inferred_from_identity():
    payload = Layer2MonitoringReader(
        SimpleNamespace(components=components(reverse=True))
    ).snapshot()

    execute(payload, r"""
renderLayer2(fixture);
const text = flatten($("layer2Formations"));
assert.ok(text.includes("L2-PRIMARY-STANDBY Current role: active"));
assert.ok(text.includes("L2-PRIMARY-ACTIVE Current role: standby"));
""")


def test_untrusted_text_not_interpreted_as_markup():
    payload = snapshot()
    payload["component_inventory"]["components"][0]["status"] = (
        "<img src=x onerror=alert(1)>"
    )

    execute(payload, r"""
renderLayer2(fixture);
const text = flatten($("layer2Formations"));
assert.ok(text.includes("<img src=x onerror=alert(1)>"));

function inspect(element) {
    assert.notEqual(element.tag, "img");
    element.children.forEach(inspect);
}
inspect($("layer2Formations"));
""")


def test_incomplete_inventory_disclosed():
    mapping = components()
    del mapping["L2-PRIMARY-ACTIVE"]

    payload = Layer2MonitoringReader(
        SimpleNamespace(components=mapping)
    ).snapshot()

    execute(payload, r"""
renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "3 / 4");
assert.ok($("layer2Status").textContent.includes("INCOMPLETE"));
assert.equal($("layer2Verified").textContent, "0");
""")


def test_unavailable_inventory_disclosed():
    payload = Layer2MonitoringReader(
        SimpleNamespace(components=None)
    ).snapshot()

    execute(payload, r"""
renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "0 / 4");
assert.ok($("layer2Status").textContent.includes("UNAVAILABLE"));
assert.equal($("layer2Verified").textContent, "0");
""")


def test_invalid_response_clears_previous_snapshot():
    execute(snapshot(), r"""
renderLayer2(fixture);
assert.equal($("layer2Components").textContent, "4 / 4");
renderLayer2(null);
assert.equal($("layer2Components").textContent, "—");
assert.equal($("layer2Formations").children.length, 0);
""")


def test_full_javascript_syntax():
    scripts = re.findall(
        r"<script(?:\s[^>]*)?>(.*?)</script>",
        source(), flags=re.DOTALL,
    )

    assert scripts

    subprocess.run(
        ["node", "--check"],
        input="\n".join(scripts),
        text=True,
        check=True,
    )
