# Phase 8 research report and reproducibility package

Read `PHASE8_COMPARATIVE_RESULTS.md` for results and limitations, `PHASE8_BENCHMARK_RESULTS.csv` for machine-readable summaries, `PHASE8_BENCHMARK_LATENCY.svg` for the log-scale visualization and `PHASE8_RESEARCH_MANIFEST.json` for evidence fingerprints.

Reproduce in an authorized isolated laboratory, using the accepted commit and the same Python version and resource configuration. Review the Phase 8 research protocol and recorded laboratory manifest. The engineering evidence directory retains the original raw trial records, worker source, fixture seeds, complete regression XML and closure records. Verify SHA-256 against the manifest before analysis. The public package does not include private filesystem paths or raw operational data. Use the retained Step 21 worker and the exact worker hash to rerun the paired comparison with seeds 8101, 8102 and 8103, five trials per seed and five passes per trial; execute in a fresh process with the recorded resource limits. Record the VM and clock conditions. Compare descriptive trial statistics and preserve all new evidence rather than overwriting accepted measurements.

No deployment controls are disabled by this experiment. The audit hook is not an OS sandbox. Synthetic ranking is not independent real-incident ground truth. Phase 9 requires explicit authorization.
