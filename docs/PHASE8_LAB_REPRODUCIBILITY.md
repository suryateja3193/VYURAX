# Controlled laboratory and reproducibility configuration

## Read-only preflight

Capture the actual Linux VM kernel release, architecture, Python and SQLite versions, pytest/FastAPI/Uvicorn package versions, logical CPU and available affinity counts, selected memory/swap fields and monotonic-clock properties. Record this in protected engineering evidence alongside the accepted commit, storage and source fingerprints. Do not collect hostnames, network addresses, user identity, environment contents, tokens, command histories or process command lines. Historical inventory is not a substitute for present observations.

## Experiment constraints

Future experiments use dedicated candidate copies and disposable fixture databases, synthetic data, restricted resource envelopes and no live security enforcement. Begin each experiment with a verified isolated workspace, explicit network boundary, separate data and approved target scope; stop if these cannot be established. No changes to host network settings, privileged services, package installation, live runtime databases or AI provider defaults in this step. Git remote verification is engineering synchronization, not experiment traffic. No network isolation is asserted just because a local inventory succeeds.

Use deterministic seeds where applicable, document warm-up and run order, pin configuration and input hashes, retain raw trials and failed runs, and reproduce measurements after restarts. Record clock resolution, CPU affinity, VM resource constraints, external workload and measurement overhead. Same-VM measurements do not automatically generalize to physical or production hardware. Resource limits and trial durations must be specified for each benchmark before it runs.

## Status

Manifest capture and tests are configuration evidence only. No benchmark, experimental traffic, AI inference, actual security scenario execution or operational authority is established in Steps 1–4. Controlled scenario design and dataset acceptance follow in Steps 5–8. Recheck storage at each gate; retain the 10 GiB actual available reserve and 70% routine cleanup threshold. Clean only verified disposable test artifacts while preserving source, credentials, runtime databases and protected evidence.
