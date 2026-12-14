"""Review-only binding of independently validated AI output to reported approvals."""
import hashlib
import json
from backend.app.core.ai_output_validation import validate_output
from backend.app.core.ai_provider_lifecycle import detached_configuration
from backend.app.core.production_authorization_reference import review_authorization
from backend.app.models.ai_security_models import AdvisoryOutcome


def advisory_review_digest(projection, configuration, evaluated_at, response):
    try:
        cfg=detached_configuration(configuration)
        validated=validate_output(projection,cfg,evaluated_at,response)
        a=validated.advisory
        if a.outcome is not AdvisoryOutcome.REVIEW_REQUIRED or a.operational_execution_authorized is not False:
            return None
        fields=['vyurax-ai-review-v1',validated.metadata_sha256,cfg.revision,cfg.descriptor.provider_id,cfg.descriptor.revision,cfg.descriptor.kind.value,evaluated_at.isoformat(),a.request_id,a.outcome.value,a.risk.value,list(a.evidence_ids)]
        return hashlib.sha256(json.dumps(fields,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()
    except (ValueError,TypeError,AttributeError):
        return None


def review_ai_advisory(projection,configuration,evaluated_at,response,approvals,verified_reviewers,now_epoch,emergency_stop):
    if emergency_stop is not False:
        return 'WITHHELD_STOP'
    digest=advisory_review_digest(projection,configuration,evaluated_at,response)
    if digest is None:
        return 'WITHHELD_ADVISORY'
    if type(now_epoch) is not int or not 0<=now_epoch-int(evaluated_at.timestamp())<=300:
        return 'WITHHELD_FRESHNESS'
    return review_authorization(digest,approvals,verified_reviewers,now_epoch,emergency_stop)
