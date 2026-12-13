"""Read-only status of the offline advisory reference subsystem.

No ledger attachment, model invocation, live evidence collection or approval.
"""
from backend.app.core.ai_provider_lifecycle import default_configuration, known_descriptors


def ai_monitoring_snapshot():
    cfg = default_configuration()
    return dict(schema_version=1, classification='AI_ADVISORY_MONITORING',
                default_provider_id=cfg.descriptor.provider_id,
                default_provider_revision=cfg.descriptor.revision,
                default_configuration_revision=cfg.revision,
                available_reference_providers=len(known_descriptors()),
                provider_enabled=False, runtime_inference_connected=False,
                audit_ledger_connected=False, live_telemetry_connected=False,
                risk='unknown', read_only=True, reference_only=True,
                human_review_required=True, human_approval_verified=False,
                operational_execution_authorized=False, source_provenance_authenticated=False,
                external_transmission_authorized=False, real_incident_model_validated=False,
                production_readiness_established=False)
