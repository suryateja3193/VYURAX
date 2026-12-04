
import ipaddress
import hashlib
import json
import os
import stat

from datetime import datetime

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
)


def _reject_json_constant(value):
    raise ValueError(f"Non-standard JSON constant: {value}")


def _reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value

    return result


class SuricataEVEReader:
    """Bounded, stateful reader for newline-delimited Suricata EVE JSON."""

    DEFAULT_MAX_LINE_BYTES = 1024 * 1024

    def __init__(self, max_line_bytes=DEFAULT_MAX_LINE_BYTES):
        if (
            not isinstance(max_line_bytes, int)
            or isinstance(max_line_bytes, bool)
            or max_line_bytes <= 0
        ):
            raise ValueError("Maximum EVE line size must be positive.")

        self.max_line_bytes = max_line_bytes
        self._file_identity = None
        self._offset = 0

    @property
    def offset(self):
        return self._offset

    def reset(self):
        """Reset the in-memory file checkpoint."""
        self._file_identity = None
        self._offset = 0

    def get_file_identity(self, file_path):
        """Return the device/inode identity of a regular EVE file."""

        if not isinstance(file_path, (str, os.PathLike)):
            raise ValueError("A valid EVE file path is required.")

        try:
            with open(os.fspath(file_path), "rb") as eve_file:
                file_stat = os.fstat(eve_file.fileno())

                if not stat.S_ISREG(file_stat.st_mode):
                    raise ValueError(
                        "The EVE path must identify a regular file."
                    )

                return file_stat.st_dev, file_stat.st_ino
        except OSError as exc:
            raise OSError(
                "Unable to identify the Suricata EVE file."
            ) from exc

    def restore_checkpoint(self, file_path, offset):
        """Restore a durable byte checkpoint for the current EVE file."""

        if not isinstance(file_path, (str, os.PathLike)):
            raise ValueError("A valid EVE file path is required.")

        if (
            not isinstance(offset, int)
            or isinstance(offset, bool)
            or offset < 0
        ):
            raise ValueError("Reader checkpoint must be non-negative.")

        try:
            with open(os.fspath(file_path), "rb") as eve_file:
                file_stat = os.fstat(eve_file.fileno())

                if not stat.S_ISREG(file_stat.st_mode):
                    raise ValueError(
                        "The EVE path must identify a regular file."
                    )

                if offset > file_stat.st_size:
                    raise ValueError(
                        "Reader checkpoint exceeds the current file size."
                    )

                self._file_identity = (
                    file_stat.st_dev,
                    file_stat.st_ino,
                )
                self._offset = offset

        except OSError as exc:
            raise OSError(
                "Unable to restore the Suricata EVE checkpoint."
            ) from exc

    def verify_checkpoint(self, file_path, offset, processed_records):
        """Verify the complete committed file prefix against durable hashes."""

        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError("Reader checkpoint must be non-negative.")

        if not isinstance(processed_records, list):
            raise ValueError("Processed record history must be a list.")

        expected_offset = 0

        try:
            with open(os.fspath(file_path), "rb") as eve_file:
                file_stat = os.fstat(eve_file.fileno())

                if not stat.S_ISREG(file_stat.st_mode):
                    raise ValueError("The EVE path must identify a regular file.")

                if offset > file_stat.st_size:
                    raise ValueError("Checkpoint exceeds the current file size.")

                for record in processed_records:
                    start = record["start_offset"]
                    end = record["end_offset"]
                    expected_hash = record["record_hash"]

                    if (
                        not isinstance(start, int)
                        or isinstance(start, bool)
                        or not isinstance(end, int)
                        or isinstance(end, bool)
                        or start != expected_offset
                        or end <= start
                        or end > offset
                        or not isinstance(expected_hash, str)
                        or len(expected_hash) != 64
                    ):
                        raise ValueError("Invalid durable Suricata record history.")

                    eve_file.seek(start)
                    remaining = end - start
                    digest = hashlib.sha256()

                    while remaining:
                        chunk = eve_file.read(min(65536, remaining))
                        if not chunk:
                            raise ValueError("Suricata EVE checkpoint prefix is truncated.")
                        digest.update(chunk)
                        remaining -= len(chunk)

                    if digest.hexdigest() != expected_hash.lower():
                        raise ValueError("Suricata EVE processed prefix has changed.")

                    expected_offset = end

                if expected_offset != offset:
                    raise ValueError("Suricata EVE checkpoint history is incomplete.")

                return (
                    file_stat.st_dev,
                    file_stat.st_ino,
                )

        except OSError as exc:
            raise OSError("Unable to verify the Suricata EVE checkpoint.") from exc

    def read_new_records(self, file_path):
        """
        Read complete newline-delimited EVE records incrementally.

        Accepted and rejected complete records include exact byte boundaries
        and SHA-256 hashes for durable processing and deduplication.
        """

        if not isinstance(file_path, (str, os.PathLike)):
            raise ValueError("A valid EVE file path is required.")

        path = os.fspath(file_path)

        try:
            eve_file = open(path, "rb")
        except OSError as exc:
            raise OSError(
                "Unable to access the Suricata EVE file."
            ) from exc

        records = []
        record_offsets = []
        record_hashes = []
        rejected_records = []
        errors = []

        with eve_file:
            file_stat = os.fstat(eve_file.fileno())

            if not stat.S_ISREG(file_stat.st_mode):
                raise ValueError(
                    "The EVE path must identify a regular file."
                )

            identity = (file_stat.st_dev, file_stat.st_ino)

            if (
                self._file_identity != identity
                or file_stat.st_size < self._offset
            ):
                self._file_identity = identity
                self._offset = 0

            eve_file.seek(self._offset)

            while True:
                line_start = eve_file.tell()
                line = eve_file.readline(self.max_line_bytes + 1)

                if not line:
                    break

                digest = hashlib.sha256()
                digest.update(line)

                if not line.endswith(b"\n"):
                    if len(line) > self.max_line_bytes:
                        while True:
                            remainder = eve_file.readline(
                                self.max_line_bytes + 1
                            )

                            if not remainder:
                                break

                            digest.update(remainder)

                            if remainder.endswith(b"\n"):
                                break

                        self._offset = eve_file.tell()
                        error = "EVE record exceeds maximum line size."

                        errors.append({
                            "offset": line_start,
                            "error": error,
                        })
                        rejected_records.append({
                            "start_offset": line_start,
                            "end_offset": self._offset,
                            "record_hash": digest.hexdigest(),
                            "error": error,
                        })
                        continue

                    # Preserve an ordinary incomplete final record.
                    self._offset = line_start
                    break

                self._offset = eve_file.tell()

                if len(line) > self.max_line_bytes:
                    error = "EVE record exceeds maximum line size."
                    errors.append({
                        "offset": line_start,
                        "error": error,
                    })
                    rejected_records.append({
                        "start_offset": line_start,
                        "end_offset": self._offset,
                        "record_hash": digest.hexdigest(),
                        "error": error,
                    })
                    continue

                try:
                    record = json.loads(
                        line,
                        parse_constant=_reject_json_constant,
                        object_pairs_hook=_reject_duplicate_keys,
                    )
                except (UnicodeDecodeError, ValueError):
                    error = "Malformed EVE JSON record."
                    errors.append({
                        "offset": line_start,
                        "error": error,
                    })
                    rejected_records.append({
                        "start_offset": line_start,
                        "end_offset": self._offset,
                        "record_hash": digest.hexdigest(),
                        "error": error,
                    })
                    continue

                if not isinstance(record, dict):
                    error = "EVE JSON record must be an object."
                    errors.append({
                        "offset": line_start,
                        "error": error,
                    })
                    rejected_records.append({
                        "start_offset": line_start,
                        "end_offset": self._offset,
                        "record_hash": digest.hexdigest(),
                        "error": error,
                    })
                    continue

                records.append(record)
                record_offsets.append({
                    "start_offset": line_start,
                    "end_offset": self._offset,
                })
                record_hashes.append(digest.hexdigest())

        return {
            "records": records,
            "record_offsets": record_offsets,
            "record_hashes": record_hashes,
            "rejected_records": rejected_records,
            "errors": errors,
            "next_offset": self._offset,
            "file_identity": identity,
        }

class SuricataAuthorizationError(ValueError):
    """Telemetry authorization failed; preserve unprocessed evidence."""


class SuricataTelemetryAdapter:
    """Validate, authenticate, and persist Layer 1 Suricata alerts."""

    MAX_SENSOR_ID_LENGTH = 128
    MAX_SIGNATURE_LENGTH = 512
    MAX_CATEGORY_LENGTH = 256
    MAX_PROTO_LENGTH = 32
    MAX_PAYLOAD_BYTES = 8192

    SEVERITY_MAP = {
        1: "critical",
        2: "high",
        3: "medium",
        4: "low",
    }

    def __init__(
        self,
        event_manager,
        event_store,
        component_manager,
        sensor_id,
        component_id,
    ):
        if not isinstance(sensor_id, str) or not sensor_id.strip():
            raise ValueError("A valid Suricata sensor ID is required.")

        if (
            len(sensor_id) > self.MAX_SENSOR_ID_LENGTH
            or sensor_id != sensor_id.strip()
        ):
            raise ValueError("Invalid Suricata sensor ID.")

        if not isinstance(component_id, str) or not component_id.strip():
            raise ValueError("A valid Layer 1 component ID is required.")

        if not callable(getattr(event_manager, "create_event", None)):
            raise ValueError("Invalid event manager dependency.")

        if not callable(getattr(event_store, "store_outgoing_event", None)):
            raise ValueError("Invalid event store dependency.")

        if not callable(getattr(event_store, "get_suricata_checkpoint", None)):
            raise ValueError("Event store does not support Suricata checkpoints.")

        if not callable(getattr(event_store, "process_suricata_record", None)):
            raise ValueError("Event store does not support atomic Suricata ingestion.")

        if not callable(getattr(component_manager, "get_component", None)):
            raise ValueError("Invalid component manager dependency.")


        for method in (
            "get_component_snapshot",
            "assert_recovery_unrestricted",
        ):
            if not callable(getattr(component_manager, method, None)):
                raise ValueError("Invalid component manager dependency.")

        manager_lock = getattr(component_manager, "_lock", None)
        if (
            not callable(getattr(manager_lock, "__enter__", None))
            or not callable(getattr(manager_lock, "__exit__", None))
        ):
            raise ValueError("Invalid component manager synchronization.")

        manager_store = getattr(component_manager, "event_store", None)
        if manager_store is not None and manager_store is not event_store:
            raise ValueError("Component persistence store mismatch.")

        if not callable(
            getattr(event_store, "get_suricata_processed_records", None)
        ):
            raise ValueError("Event store does not support processed records.")

        if event_manager.local_formation not in {"primary", "secondary"}:
            raise ValueError("Invalid event manager formation.")

        self.event_manager = event_manager
        self.event_store = event_store
        self.component_manager = component_manager
        self.sensor_id = sensor_id
        self.component_id = component_id
        self.source_formation = event_manager.local_formation
        self.reader = SuricataEVEReader()

        self._validate_component()

    def _validate_component(self):
        """Require a healthy, verified Layer 1 active component."""

        try:

            # Check recovery restrictions and capture a detached
            # component snapshot under shared synchronization.

            with self.component_manager._lock:

                self.component_manager.assert_recovery_unrestricted(
                    self.component_id
                )

                component = (
                    self.component_manager.get_component_snapshot(
                        self.component_id
                    )
                )

        except KeyError as exc:
            raise SuricataAuthorizationError(
                "Configured Suricata component is not registered."
            ) from exc

        except PermissionError as exc:
            raise SuricataAuthorizationError(
                "Suricata component recovery authorization denied: "
                f"{exc}"
            ) from exc

        if component.layer_id != 1:
            raise SuricataAuthorizationError("Suricata component must belong to Layer 1.")

        if component.formation != Formation(self.source_formation):
            raise SuricataAuthorizationError(
                "Suricata component formation does not match the event manager."
            )

        if component.function != "external_perimeter_defense":
            raise SuricataAuthorizationError("Invalid Layer 1 component function.")

        if component.role != ComponentRole.ACTIVE:
            raise SuricataAuthorizationError("Only an active component can emit telemetry.")

        if component.status != ComponentStatus.HEALTHY:
            raise SuricataAuthorizationError("Suricata component is not healthy.")

        if component.config_verified is not True:
            raise SuricataAuthorizationError("Suricata component configuration is not verified.")

    @staticmethod
    def _validate_ip(value, field_name):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Invalid {field_name}.")

        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError(f"Invalid {field_name}.") from exc

    @staticmethod
    def _validate_port(value, field_name):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 0 <= value <= 65535
        ):
            raise ValueError(f"Invalid {field_name}.")

        return value

    @staticmethod
    def _validate_optional_string(value, field_name, max_length):
        if value is None:
            return None

        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > max_length
            or value != value.strip()
        ):
            raise ValueError(f"Invalid {field_name}.")

        return value

    @staticmethod
    def _validate_sensor_timestamp(value):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Invalid Suricata sensor timestamp.")

        try:
            timestamp = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ValueError(
                "Invalid Suricata sensor timestamp."
            ) from exc

        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError(
                "Suricata sensor timestamp must include a timezone."
            )

        return timestamp.isoformat()

    def _create_event_from_record(self, record):
        """Validate an EVE record and create its signed VYURAX event."""

        if not isinstance(record, dict):
            raise ValueError("Suricata EVE record must be an object.")

        if record.get("event_type") != "alert":
            return None

        self._validate_component()

        alert = record.get("alert")

        if not isinstance(alert, dict):
            raise ValueError("Suricata alert details are missing.")

        sensor_timestamp = self._validate_sensor_timestamp(
            record.get("timestamp")
        )

        signature = self._validate_optional_string(
            alert.get("signature"),
            "alert signature",
            self.MAX_SIGNATURE_LENGTH,
        )

        if signature is None:
            raise ValueError("Alert signature is required.")

        signature_id = alert.get("signature_id")

        if (
            not isinstance(signature_id, int)
            or isinstance(signature_id, bool)
            or signature_id < 0
        ):
            raise ValueError("Invalid Suricata signature ID.")

        severity_number = alert.get("severity")

        if (
            not isinstance(severity_number, int)
            or isinstance(severity_number, bool)
            or severity_number not in self.SEVERITY_MAP
        ):
            raise ValueError("Unsupported Suricata alert severity.")

        payload = {
            "sensor_id": self.sensor_id,
            "sensor_timestamp": sensor_timestamp,
            "signature_id": signature_id,
            "signature": signature,
            "src_ip": self._validate_ip(
                record.get("src_ip"),
                "source IP address",
            ),
            "dest_ip": self._validate_ip(
                record.get("dest_ip"),
                "destination IP address",
            ),
        }

        category = self._validate_optional_string(
            alert.get("category"),
            "alert category",
            self.MAX_CATEGORY_LENGTH,
        )

        if category is not None:
            payload["category"] = category

        for field_name in ("src_port", "dest_port"):
            if field_name in record:
                payload[field_name] = self._validate_port(
                    record[field_name],
                    field_name,
                )

        proto = self._validate_optional_string(
            record.get("proto"),
            "protocol",
            self.MAX_PROTO_LENGTH,
        )

        if proto is not None:
            payload["proto"] = proto

        flow_id = record.get("flow_id")

        if flow_id is not None:
            if (
                not isinstance(flow_id, (int, str))
                or isinstance(flow_id, bool)
                or (isinstance(flow_id, int) and flow_id < 0)
                or (
                    isinstance(flow_id, str)
                    and (
                        not flow_id.strip()
                        or len(flow_id) > 128
                    )
                )
            ):
                raise ValueError("Invalid Suricata flow ID.")

            payload["flow_id"] = flow_id

        serialized_payload = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

        if len(serialized_payload) > self.MAX_PAYLOAD_BYTES:
            raise ValueError("Suricata alert payload exceeds size limit.")

        target_formation = (
            "secondary"
            if self.source_formation == "primary"
            else "primary"
        )

        return self.event_manager.create_event(
            target_formation=target_formation,
            layer_id=1,
            event_type="suricata.alert",
            severity=self.SEVERITY_MAP[severity_number],
            component_id=self.component_id,
            payload=payload,
        )

    def ingest_record(self, record):
        """Create and durably persist one valid Suricata alert."""

        event = self._create_event_from_record(record)

        if event is None:
            return None

        persisted = self.event_store.store_outgoing_event(event)

        if persisted is not True:
            raise RuntimeError(
                "Suricata alert could not be persisted to the event outbox."
            )

        return event

    def ingest_file(self, file_path):
        """Ingest complete EVE records with durable per-record checkpoints."""

        device_id, inode_id = self.reader.get_file_identity(file_path)
        checkpoint = self.event_store.get_suricata_checkpoint(
            self.sensor_id, device_id, inode_id
        )
        processed_records = self.event_store.get_suricata_processed_records(
            self.sensor_id, device_id, inode_id
        )

        verified_identity = self.reader.verify_checkpoint(
            file_path,
            checkpoint,
            processed_records,
        )

        if verified_identity != (device_id, inode_id):
            self.reader.reset()
            raise RuntimeError(
                "Suricata EVE file identity changed during checkpoint verification."
            )

        self.reader.restore_checkpoint(file_path, checkpoint)

        try:
            result = self.reader.read_new_records(file_path)
        except Exception:
            self.reader.reset()
            raise

        if result["file_identity"] != (device_id, inode_id):
            self.reader.reset()
            raise RuntimeError(
                "Suricata EVE file identity changed during ingestion."
            )

        records = result["records"]
        offsets = result["record_offsets"]
        hashes = result["record_hashes"]
        rejected_records = result["rejected_records"]

        if not (len(records) == len(offsets) == len(hashes)):
            self.reader.restore_checkpoint(file_path, checkpoint)
            raise RuntimeError(
                "Suricata reader returned inconsistent record metadata."
            )

        pending = []

        for record, record_offset, record_hash in zip(records, offsets, hashes):
            pending.append({
                "start_offset": record_offset["start_offset"],
                "end_offset": record_offset["end_offset"],
                "record_hash": record_hash,
                "record": record,
                "rejection_error": None,
            })

        for rejected in rejected_records:
            pending.append({
                "start_offset": rejected["start_offset"],
                "end_offset": rejected["end_offset"],
                "record_hash": rejected["record_hash"],
                "record": None,
                "rejection_error": rejected["error"],
            })

        pending.sort(key=lambda item: item["start_offset"])

        counts = {
            "events_created": 0,
            "ignored": 0,
            "rejected": 0,
            "duplicates": 0,
        }

        try:
            for item in pending:
                event = None

                if item["rejection_error"] is not None:
                    outcome = "REJECTED"
                elif item["record"].get("event_type") != "alert":
                    outcome = "IGNORED"
                else:
                    try:
                        event = self._create_event_from_record(item["record"])
                    except SuricataAuthorizationError:
                        raise
                    except ValueError:
                        outcome = "REJECTED"
                    else:
                        outcome = "EVENT_CREATED"

                committed = self.event_store.process_suricata_record(
                    sensor_id=self.sensor_id,
                    device_id=device_id,
                    inode_id=inode_id,
                    start_offset=item["start_offset"],
                    end_offset=item["end_offset"],
                    record_hash=item["record_hash"],
                    outcome=outcome,
                    event=event,
                )

                if not committed:
                    counts["duplicates"] += 1
                elif outcome == "EVENT_CREATED":
                    counts["events_created"] += 1
                elif outcome == "IGNORED":
                    counts["ignored"] += 1
                else:
                    counts["rejected"] += 1

        except Exception:
            durable_offset = self.event_store.get_suricata_checkpoint(
                self.sensor_id, device_id, inode_id
            )
            self.reader.restore_checkpoint(file_path, durable_offset)
            raise

        counts["records_processed"] = sum(counts.values())
        counts["next_offset"] = self.reader.offset
        return counts
