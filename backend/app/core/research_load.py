"""Bounded concurrent offline pipeline; fixed workloads and capped sustained trial."""
from concurrent.futures import ThreadPoolExecutor
from time import perf_counter_ns, process_time_ns
from backend.app.core.research_dataset import contract_dataset, dataset_digest
from backend.app.core.research_pipeline import process_attempt, summarize_attempts


def load_trial(seed, workers, passes, duration_ns=0):
    if type(workers) is not int or workers not in (1,2,4) or type(passes) is not int or not 1<=passes<=200:
        raise ValueError('invalid load plan')
    if type(duration_ns) is not int or not 0<=duration_ns<=5_000_000_000:
        raise ValueError('invalid duration')
    data=contract_dataset(seed)
    attempts=[]; completed=0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for _ in range(2):
            if not all(a['correct'] for a in pool.map(process_attempt,data)):
                raise ValueError('warmup mismatch')
        start=perf_counter_ns(); cpu=process_time_ns()
        for _ in range(passes):
            attempts.extend(pool.map(process_attempt,data))
            completed+=1
            if duration_ns and perf_counter_ns()-start>=duration_ns:
                break
        elapsed=perf_counter_ns()-start; consumed=process_time_ns()-cpu
    return dict(seed=seed, dataset_sha256=dataset_digest(seed), workers=workers, planned_passes=passes,
                completed_passes=completed, duration_target_ns=duration_ns,
                duration_reached=bool(duration_ns and elapsed>=duration_ns),
                **summarize_attempts(attempts,elapsed,consumed))
