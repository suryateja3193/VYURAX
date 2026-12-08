"""Private simulation-only event and result journal."""

from contextlib import closing
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic_ns
import json
import os
import sqlite3
import stat


_sink = ContextVar("demonstration_event_sink", default=None)


def emit(stage, details=None):
    sink = _sink.get()
    if sink is not None:
        sink.append(stage, details or {})


def bind(journal):
    return _sink.set(journal)


def unbind(token):
    _sink.reset(token)


class DemonstrationJournal:
    def __init__(self, session_root, *, create=True):
        root = Path(session_root)

        if (
            root.resolve() != root
            or not root.is_dir()
            or root.stat().st_uid != os.getuid()
            or root.stat().st_mode & 0o077
            or not root.name.startswith("session-")
            or root.parent != (
                Path.home().resolve()
                / ".local/share/vyurax-demo"
            )
        ):
            raise PermissionError("Unsafe journal location.")

        self.path = root / "demonstration-journal.sqlite3"
        self.started = monotonic_ns()
        self.read_only = not create

        if create:
            fd = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT |
                os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
            os.close(fd)

        info = self.path.lstat()

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or self.path.resolve() != self.path
        ):
            raise PermissionError("Unsafe journal file.")

        if create:
            with closing(self.connect()) as connection:
                connection.executescript("""
                    CREATE TABLE events (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        stage TEXT NOT NULL,
                        observed_at TEXT NOT NULL,
                        elapsed_ns INTEGER NOT NULL,
                        details TEXT NOT NULL
                    );
                    CREATE TABLE final_result (
                        singleton INTEGER PRIMARY KEY
                            CHECK(singleton = 1),
                        payload TEXT NOT NULL
                    );
                """)

    def connect(self):
        if self.read_only:
            connection = sqlite3.connect(
                self.path.as_uri() + "?mode=ro",
                uri=True,
                timeout=10,
            )
            connection.execute("PRAGMA query_only=ON")
        else:
            connection = sqlite3.connect(
                self.path,
                timeout=10,
            )
            connection.execute("PRAGMA synchronous=FULL")

        connection.row_factory = sqlite3.Row
        return connection

    def append(self, stage, details):
        if self.read_only:
            raise PermissionError("Historical journal is read-only.")

        with closing(self.connect()) as connection:
            with connection:
                connection.execute(
                    """INSERT INTO events
                       (stage, observed_at, elapsed_ns, details)
                       VALUES (?, ?, ?, ?)""",
                    (
                        stage,
                        datetime.now(timezone.utc).isoformat(),
                        monotonic_ns() - self.started,
                        json.dumps(details, sort_keys=True),
                    ),
                )

    def events(self):
        with closing(self.connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM events ORDER BY sequence"
            ).fetchall()

        return [
            {
                "sequence": row["sequence"],
                "stage": row["stage"],
                "observed_at": row["observed_at"],
                "elapsed_ns": row["elapsed_ns"],
                "details": json.loads(row["details"]),
                "classification": "SYNTHETIC_LABORATORY",
            }
            for row in rows
        ]

    def finish(self, status, result):
        if self.read_only:
            raise PermissionError("Historical journal is read-only.")

        if status not in {"COMPLETED", "BLOCKED", "ERROR"}:
            raise ValueError("Invalid terminal scenario state.")

        payload = {
            "classification": "SYNTHETIC_LABORATORY",
            "status": status,
            "result": result,
            "operational_authorization": False,
        }

        with closing(self.connect()) as connection:
            with connection:
                connection.execute(
                    "INSERT INTO final_result VALUES (1, ?)",
                    (json.dumps(payload, sort_keys=True),),
                )

                details = {
                    "status": status,
                    "total_execution_ns": (
                        result.get("total_execution_ns", 0)
                        if result is not None else 0
                    ),
                }

                connection.execute(
                    """
                    INSERT INTO events
                    (stage, observed_at, elapsed_ns, details)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        "SCENARIO_FINISHED"
                        if status != "ERROR"
                        else "SCENARIO_ERROR",
                        datetime.now(timezone.utc).isoformat(),
                        monotonic_ns() - self.started,
                        json.dumps(details, sort_keys=True),
                    ),
                )

    def result(self):
        with closing(self.connect()) as connection:
            row = connection.execute(
                "SELECT payload FROM final_result WHERE singleton=1"
            ).fetchone()

        return None if row is None else json.loads(row[0])
