"""Permanent ACRR dashboard structural regression."""

import re

from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

import pytest


DASHBOARD = (
    Path(__file__).resolve().parents[1]
    / "frontend"
    / "index.html"
)


@pytest.fixture
def dashboard_source():

    return DASHBOARD.read_text()


class DashboardParser(HTMLParser):

    def __init__(self):

        super().__init__()

        self.ids = []
        self.links = []

    def handle_starttag(self, tag, attrs):

        attributes = dict(attrs)

        if attributes.get("id"):

            self.ids.append(attributes["id"])

        if tag == "a":

            self.links.append(attributes.get("href"))


def test_acrr_dashboard_navigation(dashboard_source):

    parser = DashboardParser()

    parser.feed(dashboard_source)

    assert "#acrr" in parser.links
    assert "acrr" in parser.ids


def test_acrr_dashboard_unique_identifiers(dashboard_source):

    parser = DashboardParser()

    parser.feed(dashboard_source)

    assert all(
        count == 1
        for count in Counter(parser.ids).values()
    )


@pytest.mark.parametrize("identifier", [
    "acrrTotal",
    "acrrUnresolved",
    "acrrEvidenceTotal",
    "acrrApprovalTotal",
    "acrrLifecycle",
    "acrrSourceStatus",
    "acrrEvidenceSummary",
    "acrrApprovalSummary",
    "acrrRemediationRecords",
    "acrrEvidenceRecords",
    "acrrApprovalRecords",
    "acrrOwnershipRecords",
    "acrrOrchestrationSummary",
    "acrrOrchestrationRecords",
])
def test_acrr_dashboard_panel_present(
    dashboard_source,
    identifier,
):

    parser = DashboardParser()

    parser.feed(dashboard_source)

    assert identifier in parser.ids


def test_acrr_dashboard_authenticated_refresh(
    dashboard_source,
):

    assert '["acrr", renderACRR]' in dashboard_source

    assert '"X-API-Key": apiKey' in (
        dashboard_source
    )

    assert 'cache: "no-store"' in dashboard_source

    # Every endpoint receives the same captured credential.
    assert "const collectionKey = monitoringApiKey;" in (
        dashboard_source
    )

    assert (
        "sections.map(([name]) => "
        "fetchSection(name, collectionKey))"
    ) in dashboard_source

    # A completed response must not be accepted under
    # credentials different from those used for collection.
    assert "collectionKey !== monitoringApiKey" in (
        dashboard_source
    )

    assert (
        'clearProtectedMonitoring("Monitoring credentials changed.");'
    ) in dashboard_source

    assert '$("apiKeyInput").disabled = true;' in (
        dashboard_source
    )

    assert '$("apiKeyInput").disabled = false;' in (
        dashboard_source
    )

    assert 'result.reason?.httpStatus === 401' in (
        dashboard_source
    )

    assert 'clearProtectedMonitoring("Authentication failed.");' in (
        dashboard_source
    )


def test_acrr_dashboard_no_credential_storage(
    dashboard_source,
):

    assert "localStorage" not in dashboard_source
    assert "sessionStorage" not in dashboard_source


def test_acrr_dashboard_safe_rendering(
    dashboard_source,
):

    code = dashboard_source.split(
        "const ACRR_SOURCE_NAMES =",
        1,
    )[1].split(
        "let dashboardRefreshInProgress",
        1,
    )[0]

    assert ".innerHTML" not in code
    assert ".outerHTML" not in code
    assert "insertAdjacentHTML" not in code

    assert "textContent" in code
    assert "document.createElement" in code


def test_acrr_dashboard_bounded_records(
    dashboard_source,
):

    assert "const limit = 100;" in dashboard_source

    assert "records.slice(0, limit)" in dashboard_source


def test_acrr_dashboard_monitoring_boundary(
    dashboard_source,
):

    assert "SIMULATION ONLY" in dashboard_source

    assert "snapshot.operational_authorization !== false" in (
        dashboard_source
    )

    assert "CONTROLLED_LABORATORY" in dashboard_source


def test_acrr_dashboard_refresh_serialization(
    dashboard_source,
):

    assert "dashboardRefreshInProgress" in dashboard_source

    assert "await collectDashboardSnapshot();" in (
        dashboard_source
    )

    assert "finally {" in dashboard_source


def test_acrr_dashboard_source_failure_handling(
    dashboard_source,
):

    assert 'clearACRR("ACRR endpoint unavailable.");' in (
        dashboard_source
    )

    assert 'clearACRR("Invalid ACRR monitoring response.");' in (
        dashboard_source
    )


@pytest.mark.parametrize("section", [
    "overview",
    "architecture",
    "components",
    "formations",
    "aslfr",
    "cadr",
    "events",
    "firewall-audit",
    "diagnostics",
])
def test_acrr_dashboard_legacy_sections(
    dashboard_source,
    section,
):

    parser = DashboardParser()

    parser.feed(dashboard_source)

    assert section in parser.ids
    assert f"#{section}" in parser.links
