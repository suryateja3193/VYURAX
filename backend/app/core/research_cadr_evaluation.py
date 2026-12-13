"""CADR advisory reference measurement entry point."""
from backend.app.core.research_defense_review import review_trial

def cadr_trial(seed, passes):
    return review_trial('cadr',seed,passes)
