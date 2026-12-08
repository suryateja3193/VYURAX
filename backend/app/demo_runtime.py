"""Isolated runtime for synthetic VYURAX demonstrations.

This module does not authorize operational recovery,
network actions, firewall changes, or trust restoration.
"""

from dataclasses import dataclass, field
import os
from pathlib import Path
import secrets
import stat
import tempfile

from backend.app.runtime import (
    VYURAXRuntime,
    _build_runtime,
)


@dataclass(frozen=True, slots=True)
class DemonstrationRuntime:
    session_root: Path
    database_path: Path
    runtime: VYURAXRuntime = field(repr=False)
    monitoring_key: str = field(repr=False)
    event_secret: bytes = field(repr=False)
    classification: str = "SYNTHETIC_LABORATORY"


def _validate_directory(path):
    info = path.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
    ):
        raise RuntimeError(
            "Unsafe demonstration directory."
        )


def _private_root():
    home = Path.home().resolve()

    root = home / ".local/share/vyurax-demo"

    for path in (root, *root.parents):
        if os.path.lexists(path):
            _validate_directory(path)

    configured = os.environ.get(
        "VYURAX_EVENT_STORE_PATH"
    )

    permanent_paths = {
        (
            home
            / "VYURAX/data/vyurax-runtime.sqlite3"
        ).resolve(),
    }

    if configured:
        path = Path(configured).expanduser()

        if not path.is_absolute():
            raise RuntimeError(
                "Unsafe configured runtime boundary."
            )

        permanent_paths.add(path.resolve())

    if any(
        path.is_relative_to(root)
        for path in permanent_paths
    ):
        raise RuntimeError(
            "Demonstration storage overlaps runtime."
        )

    root.mkdir(
        parents=True,
        mode=0o700,
        exist_ok=True,
    )

    _validate_directory(root)

    info = root.lstat()

    if (
        root.resolve() != root
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise RuntimeError(
            "Demonstration root must be private."
        )

    return root


def create_demonstration_runtime():
    """Create an independent, newly allocated session."""

    root = _private_root()

    session = Path(tempfile.mkdtemp(
        prefix="session-",
        dir=root,
    ))

    database = session / "demo.sqlite3"

    if os.path.lexists(database):
        raise RuntimeError(
            "Unexpected existing demonstration database."
        )

    event_secret = secrets.token_bytes(32)
    monitoring_key = secrets.token_urlsafe(32)

    # Explicit arguments only. No inherited database
    # path, event secret, or monitoring key is used.
    runtime = _build_runtime(
        database,
        event_secret,
    )

    info = database.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != os.getuid()
        or database.resolve() != database
    ):
        raise RuntimeError(
            "Unsafe demonstration database."
        )

    database.chmod(0o600)

    if len(runtime.component_manager.components) != 32:
        raise RuntimeError(
            "Incomplete demonstration deployment."
        )

    return DemonstrationRuntime(
        session_root=session,
        database_path=database,
        runtime=runtime,
        monitoring_key=monitoring_key,
        event_secret=event_secret,
    )
