"""Cross-layer, review-only handoff for ASLFR, CADR and ACRR."""
import hashlib
import json
from backend.app.core.production_layer_integration import review_perimeter_network
from backend.app.core.production_identity_endpoint_application import review_identity_endpoint_application
from backend.app.core.production_data_privileged_critical import review_data_privileged_critical
from backend.app.core.production_authorization_reference import review_authorization

REVIEWS=(review_perimeter_network,review_identity_endpoint_application,review_data_privileged_critical)
OPERATIONS=('ASLFR','CADR','ACRR')


def prepare_review(operation,rows,groups,now_epoch):
    """Recompute all group reviews; bind a proposed review to exact reported evidence."""
    if type(operation) is not str or operation not in OPERATIONS or type(groups) is not tuple or len(groups)!=3:
        return None
    evidence=[]
    for review,group in zip(REVIEWS,groups):
        if type(group) is not tuple or len(group)!=2:
            return None
        result=review(rows,group[0],group[1],now_epoch)
        if result.outcome!='REFERENCE_REVIEW_COMPLETE' or result.operational_execution_authorized is not False:
            return None
        evidence.append(result.evidence_digest)
    return hashlib.sha256(json.dumps(['vyurax-operation-review-v1',operation,evidence],separators=(',',':')).encode()).hexdigest()


def review_operation(operation,rows,groups,approvals,verified_reviewers,now_epoch,emergency_stop):
    if emergency_stop is not False:
        return 'WITHHELD_STOP'
    digest=prepare_review(operation,rows,groups,now_epoch)
    if digest is None:
        return 'WITHHELD_EVIDENCE'
    return review_authorization(digest,approvals,verified_reviewers,now_epoch,emergency_stop)
