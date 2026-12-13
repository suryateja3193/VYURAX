"""Report measured process CPU, process peak RSS and serialized evidence size."""
import json


def resource_summary(trials, peak_rss_kib):
    if type(trials) is not list or not 1<=len(trials)<=30 or type(peak_rss_kib) is not int or peak_rss_kib<=0:
        raise ValueError('invalid resource measurement')
    for t in trials:
        if type(t['cpu_ns']) is not int or t['cpu_ns']<0 or type(t['elapsed_ns']) is not int or t['elapsed_ns']<=0:
            raise ValueError('invalid timing')
    cpu=sum(t['cpu_ns'] for t in trials)
    wall=sum(t['elapsed_ns'] for t in trials)
    return dict(cpu_ns=cpu, wall_ns=wall, cpu_percent_of_one_core=100*cpu/wall if cpu else None,
                zero_cpu_samples=sum(t['cpu_ns']==0 for t in trials), peak_rss_kib=peak_rss_kib,
                serialized_trials_bytes=len(json.dumps(trials,sort_keys=True,allow_nan=False).encode('utf-8')),
                storage_scope='serialized_trial_records_not_operational_database',
                rss_scope='process_lifetime_high_water_not_incremental_allocation')
