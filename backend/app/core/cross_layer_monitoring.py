"""Offline consistency assessment for separately collected advisory reports."""
from dataclasses import dataclass, field
from enum import Enum
from backend.app.core.cross_layer_topology import EXPECTED_IDS


class MonitoringState(str, Enum):
    CONSISTENT_REFERENCE = 'CONSISTENT_REFERENCE'
    INCOMPLETE = 'INCOMPLETE'
    CONFLICTING = 'CONFLICTING'
    UNAVAILABLE = 'UNAVAILABLE'


@dataclass(frozen=True, slots=True)
class MonitoringAssessment:
    state: MonitoringState
    checked_layers: int = 0
    reported_components: int = 0
    reference_only: bool = field(default=True, init=False)
    snapshot_atomic: bool = field(default=False, init=False)
    human_review_required: bool = field(default=True, init=False)
    source_freshness_verified: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    production_readiness_established: bool = field(default=False, init=False)


FALSE_FLAGS = ('operational_execution_authorized','operationally_authorized','automatic_recovery_authorized',
               'automatic_rotation_authorized','automatic_remediation_authorized','operational_evidence_authenticated',
               'trust_restoration_authorized','production_readiness_established')


def assess_monitoring(reports, components, health):
    """Compare six domain reports and inherited aggregate sources; never infer live protection."""
    if any(type(v) is not dict for v in (reports,components,health)):
        return MonitoringAssessment(MonitoringState.UNAVAILABLE)
    keys = {f'layer{i}' for i in range(3,9)}
    if set(reports)-keys:
        return MonitoringAssessment(MonitoringState.CONFLICTING)
    if set(reports)!=keys:
        return MonitoringAssessment(MonitoringState.INCOMPLETE)
    try:
        persisted = components['persisted']
        if persisted['available'] is not True:
            return MonitoringAssessment(MonitoringState.UNAVAILABLE)
        total = persisted['data']['total']
        if type(total) is not int or total != 32:
            return MonitoringAssessment(MonitoringState.CONFLICTING)
        available, expected = health['available_sources'], health['total_sources']
        if type(available) is not int or type(expected) is not int or expected != 6 or not 0 <= available <= expected:
            return MonitoringAssessment(MonitoringState.CONFLICTING)
        if available != expected:
            return MonitoringAssessment(MonitoringState.INCOMPLETE)
        seen=set()
        for layer in range(3,9):
            report=reports[f'layer{layer}']
            if type(report) is not dict or type(report.get('layer_id')) is not int or report['layer_id'] != layer:
                return MonitoringAssessment(MonitoringState.CONFLICTING)
            # Earlier domain contracts vary; any present authority flag must remain false.
            if any(flag in report and report[flag] is not False for flag in FALSE_FLAGS):
                return MonitoringAssessment(MonitoringState.CONFLICTING)
            if layer >= 6 and (any(report.get(flag) is not False for flag in FALSE_FLAGS)
                    or report.get('read_only') is not True or report.get('reference_only') is not True
                    or report.get('human_review_required') is not True or report.get('snapshot_atomic') is not False
                    or type(report.get('verified_live_capabilities')) is not int or report['verified_live_capabilities'] != 0):
                return MonitoringAssessment(MonitoringState.CONFLICTING)
            inventory=report['component_inventory']
            count=inventory['reported_count']
            if type(count) is not int or not 0 <= count <= 4:
                return MonitoringAssessment(MonitoringState.CONFLICTING)
            if count != 4:
                return MonitoringAssessment(MonitoringState.INCOMPLETE)
            entries=inventory['components']
            if type(entries) is not list or len(entries)!=4 or any(type(x) is not dict for x in entries):
                return MonitoringAssessment(MonitoringState.CONFLICTING)
            ids=[x['component_id'] for x in entries]
            expected_ids={i for i in EXPECTED_IDS if i.startswith(f'L{layer}-')}
            if any(type(i) is not str for i in ids) or set(ids)!=expected_ids or len(set(ids))!=4 or seen.intersection(ids):
                return MonitoringAssessment(MonitoringState.CONFLICTING)
            seen.update(ids)
        return MonitoringAssessment(MonitoringState.CONSISTENT_REFERENCE,6,len(seen))
    except (KeyError, TypeError, ValueError, AttributeError):
        return MonitoringAssessment(MonitoringState.UNAVAILABLE)
