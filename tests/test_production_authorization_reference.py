from dataclasses import replace
from backend.app.core.production_authorization_reference import ReferenceApproval, review_authorization

D='0'*64
A=ReferenceApproval('a',D,100,200)
B=ReferenceApproval('b',D,100,200)
R=frozenset(('a','b'))

def review(approvals=(A,B), reviewers=R, now=150, stop=False, digest=D):
    return review_authorization(digest,approvals,reviewers,now,stop)

def test_valid_review_no_authority():
    assert review()=='REFERENCE_REVIEW_COMPLETE_NO_EXECUTION_AUTHORITY'

def test_emergency_stop():
    assert review(stop=True)=='WITHHELD_STOP'

def test_unknown_stop_fails_closed():
    assert review(stop=None)=='WITHHELD_STOP'

def test_single_approval():
    assert review((A,))=='WITHHELD_INVALID'

def test_duplicate_approver():
    assert review((A,A))=='WITHHELD_INVALID'

def test_unknown_approver():
    assert review(reviewers=frozenset(('a',)))=='WITHHELD_INVALID'

def test_wrong_digest():
    assert review((A,replace(B,action_digest='1'*64)))=='WITHHELD_INVALID'

def test_expired_approval():
    assert review(now=200)=='WITHHELD_INVALID'

def test_future_approval():
    assert review(now=99)=='WITHHELD_INVALID'

def test_excessive_validity_or_bad_clock():
    assert review((A,replace(B,expires_epoch=401)))=='WITHHELD_INVALID'
    assert review(now=True)=='WITHHELD_INVALID'
