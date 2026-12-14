# Phase 9 — Capacity and protected evidence lifecycle

Measure actual filesystem usage and available bytes on the project, engineering evidence, pytest temporary and /tmp paths. Paths on the same filesystem must not be counted as separate free capacity. Report engineering used/total and actual available space separately from df utilization, which accounts differently for reserved blocks.

## Authorized storage policy

The 70% threshold triggers controlled cleanup, not an execution prohibition. At or above 70%, verify the previous controlled cleanup at the start of a major step and schedule cleanup of newly generated, verified disposable fixtures at the safe major-step boundary. If cleanup has already exhausted the authorized inventory, report this and continue while the actual free-space reserve is satisfied. The minimum actual available space is 10 GiB on the project, evidence and regression filesystems and 64 MiB on /tmp. Stop safely on a reserve failure. Check storage before and after engineering gates and regression runs; mandatory controlled cleanup remains required after every major step regardless of utilization. No expansion of deletion scope to reach a percentage is permitted. Execute one major step per comprehensive command.

## Capacity planning

Compare actual accepted closure measurements, not temporary peak usage, for growth estimates. Phase 8 final used storage was approximately 81.975 GiB; Phase 9 Steps 1, 2 and 3 ended at approximately 82.287, 82.599 and 82.912 GiB. Each observation is rounded. The three-step mean is a planning estimate, not a validated future workload forecast. Record current transient regression measurements separately from the previous accepted closure; use actual free-space measurements and the reserve to estimate capacity headroom. Reassess after every major step. Seek separately authorized capacity expansion or verified archival if projected growth threatens the reserve. Never treat an estimate as permission to exceed the reserve.

## Protected evidence lifecycle

Keep protected source, permanent tests, runtime databases, credentials, unique logs, failed-run evidence, historical workspaces and necessary backups. Delete only verified disposable test fixtures under explicitly bound temporary roots with containment and link checks; record inventory and actual reclaimed bytes. Never delete protected evidence to meet a percentage. An archive must preserve exact hashes, authenticated provenance, retention policy, retrievability and tested restore; removal of originals requires separate authorization. No archival, VM disk expansion or real deployment is performed here.
