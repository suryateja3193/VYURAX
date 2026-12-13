"""Bounded local inference worker, never an operational execution path.

Linux child resource limits and parent wait budget; not a sandbox or a global
rate limiter. Only the pinned, structured in-process providers are admitted.
"""
import json
import multiprocessing
import resource
import threading
import time
from backend.app.core.ai_input_guard import validate_input, analyze_guarded
from backend.app.core.ai_output_validation import validate_output
from backend.app.core.ai_privacy import PrivacyProjection
from backend.app.core.ai_provider_lifecycle import detached_configuration
from backend.app.models.ai_security_models import AdvisoryReference, AdvisoryOutcome, RiskLevel

_MAX_WIRE = 16384
_SLOT = threading.BoundedSemaphore(1)


def _worker(pipe, projection, config, evaluated_at):
    try:
        resource.setrlimit(resource.RLIMIT_AS, (256 * 2**20, 256 * 2**20))
        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        result = analyze_guarded(projection, config, evaluated_at)
        raw = json.dumps([result.request_id, result.outcome.value, result.risk.value,
                          list(result.evidence_ids)], ensure_ascii=True).encode('ascii')
        if len(raw) <= _MAX_WIRE:
            pipe.send_bytes(raw)
    finally:
        pipe.close()


def analyze_bounded(projection, configuration, evaluated_at, *, timeout_ms=2000):
    """Return validated advisory; busy, failed or timed-out worker is unavailable.

    Budget is per worker invocation; process startup, validation and cleanup add
    overhead. A single worker slot is enforced per calling Python process.
    """
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 5000:
        raise ValueError('Invalid inference wait budget')
    req = validate_input(projection, evaluated_at)
    cfg = detached_configuration(configuration)
    projected = PrivacyProjection(projection.telemetry)
    unavailable = AdvisoryReference(req.request_id, AdvisoryOutcome.UNAVAILABLE, RiskLevel.UNKNOWN)
    def result(response):
        return validate_output(projected, cfg, evaluated_at, response)
    if not cfg.enabled or not _SLOT.acquire(blocking=False):
        return result(unavailable)
    reader = writer = process = None
    started = False
    response = unavailable
    try:
        context = multiprocessing.get_context('spawn')
        reader, writer = context.Pipe(duplex=False)
        process = context.Process(target=_worker, args=(writer, projected, cfg, evaluated_at), daemon=True)
        deadline = time.monotonic() + timeout_ms / 1000
        process.start()
        started = True
        writer.close()
        if reader.poll(max(0, deadline-time.monotonic())):
            raw = reader.recv_bytes(_MAX_WIRE)
            fields = json.loads(raw.decode('ascii'))
            if type(fields) is not list or len(fields) != 4 or type(fields[3]) is not list:
                raise ValueError('Invalid worker response')
            candidate = AdvisoryReference(fields[0], AdvisoryOutcome(fields[1]), RiskLevel(fields[2]), tuple(fields[3]))
            process.join(max(0, deadline-time.monotonic()))
            if process.exitcode == 0 and time.monotonic() <= deadline:
                response = candidate
    except (OSError, EOFError, ValueError, TypeError, RuntimeError):
        pass
    finally:
        if reader is not None:
            reader.close()
        if writer is not None:
            writer.close()
        try:
            if started:
                if process.is_alive():
                    process.terminate()
                    process.join(0.25)
                if process.is_alive():
                    process.kill()
                    process.join(1)
                if process.is_alive():
                    # Do not release capacity if termination could not be verified.
                    raise RuntimeError('Inference worker termination unverified')
                process.close()
        except Exception:
            raise
        else:
            _SLOT.release()
    return result(response)
