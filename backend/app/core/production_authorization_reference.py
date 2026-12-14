"""Review-only authorization reference; never grants operational authority."""
import re
from dataclasses import dataclass

@dataclass(frozen=True)
class ReferenceApproval:
    approver: str
    action_digest: str
    issued_epoch: int
    expires_epoch: int

def review_authorization(action_digest, approvals, verified_reviewers, now_epoch, emergency_stop):
    # The caller must independently verify identities and approval provenance.
    # Even a valid reference decision is not an execution token.
    if emergency_stop is not False:
        return 'WITHHELD_STOP'
    if (type(action_digest) is not str or re.fullmatch(r'[0-9a-f]{64}',action_digest) is None
            or type(approvals) is not tuple or len(approvals)!=2 or type(verified_reviewers) is not frozenset
            or type(now_epoch) is not int or not 0<=now_epoch<=2**63-1):
        return 'WITHHELD_INVALID'
    seen=set()
    for a in approvals:
        if (type(a) is not ReferenceApproval or type(a.approver) is not str or re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',a.approver) is None
                or a.approver not in verified_reviewers or a.approver in seen or type(a.action_digest) is not str or a.action_digest!=action_digest
                or type(a.issued_epoch) is not int or type(a.expires_epoch) is not int
                or not 0<=a.issued_epoch<=now_epoch<a.expires_epoch<=2**63-1 or not 1<=a.expires_epoch-a.issued_epoch<=300):
            return 'WITHHELD_INVALID'
        seen.add(a.approver)
    return 'REFERENCE_REVIEW_COMPLETE_NO_EXECUTION_AUTHORITY'
