"""Frozen baseline trial schedule; synthetic advisory contract only."""
from dataclasses import dataclass
from backend.app.core.research_dataset import SEEDS, dataset_digest


@dataclass(frozen=True)
class TrialPlan:
    seed: int
    repeat: int
    dataset_sha256: str
    warmup_passes: int = 2
    measured_passes: int = 3


def baseline_plan():
    # Rotate seed order across repeated blocks. No measured outcome controls scheduling.
    return tuple(TrialPlan(seed, repeat, dataset_digest(seed))
                 for repeat in range(5) for seed in SEEDS[repeat % 3:] + SEEDS[:repeat % 3])


def validate_trial(plan):
    if type(plan) is not TrialPlan or type(plan.repeat) is not int or not 0 <= plan.repeat < 5:
        raise ValueError('unregistered trial')
    if type(plan.seed) is not int or plan.seed not in SEEDS or plan.dataset_sha256 != dataset_digest(plan.seed):
        raise ValueError('unregistered dataset')
    if type(plan.warmup_passes) is not int or plan.warmup_passes != 2 or type(plan.measured_passes) is not int or plan.measured_passes != 3:
        raise ValueError('unregistered trial size')
    return TrialPlan(plan.seed, plan.repeat, plan.dataset_sha256)
