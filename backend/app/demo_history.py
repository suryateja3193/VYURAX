"""Read a prior simulation journal without reopening its runtime."""

import argparse
import json
from pathlib import Path

from backend.app.core.demo_journal import DemonstrationJournal


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("session_id")
    args = parser.parse_args()

    name = args.session_id

    if (
        not name.startswith("session-")
        or Path(name).name != name
    ):
        parser.error("Invalid demonstration session ID.")

    root = (
        Path.home().resolve()
        / ".local/share/vyurax-demo"
        / name
    )

    journal = DemonstrationJournal(root, create=False)

    print(json.dumps({
        "classification": "SYNTHETIC_LABORATORY",
        "session_id": name,
        "historical_only": True,
        "runtime_reopened": False,
        "operational_authorization": False,
        "result": journal.result(),
        "events": journal.events(),
    }, indent=2))


if __name__ == "__main__":
    main()
