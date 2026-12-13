"""ACRR advisory reference measurement entry point."""
from backend.app.core.research_defense_review import review_trial

def acrr_trial(seed, passes):
    return review_trial('acrr',seed,passes)
