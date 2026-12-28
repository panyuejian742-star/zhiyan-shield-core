"""Two isolated exits with the same audit gap and different SQLite outcomes."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.security import AgentSecurityGuard, ExternalToolSpec, SecureAgentGateway
from scripts.security.inspect_unresolved_calls import inspect_calls


def isolated_writer(scenario):
    # Never open an existing database or journal for writing.
    Path("notes.sqlite").touch(exist_ok=False)
    Path("journal.jsonl").touch(exist_ok=False)
    with closing(sqlite3.connect("notes.sqlite")) as db:
        db.execute("CREATE TABLE notes(id TEXT PRIMARY KEY)")
        db.commit()
    gateway = SecureAgentGateway(AgentSecurityGuard(audit_path=Path("journal.jsonl")))
    gateway.register(ExternalToolSpec("workspace_notes", "Store a synthetic note"))

    def write_note(arguments):
        with closing(sqlite3.connect("notes.sqlite")) as db:
            db.execute("INSERT INTO notes(id) VALUES (?)", (arguments["id"],))
            if scenario == "after_commit":
                db.commit()
            # Only this isolated process exits. No post-tool receipt is produced.
            os._exit(23)

    gateway.execute("workspace_notes", {"id": "note-1"}, write_note, {"run_id": "demo"})
    raise RuntimeError("Unexpected return from simulated stop")


def demonstrate(scenario):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        database = root / "notes.sqlite"
        process = subprocess.run(
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--isolated", scenario],
            cwd=root, timeout=20, stdin=subprocess.DEVNULL,
            env={k: v for k, v in os.environ.items() if not k.startswith("AGENT_SECURITY_")},
        )
        if process.returncode != 23:
            raise RuntimeError("The child did not stop at the intended boundary")
        audit = inspect_calls(root / "journal.jsonl")
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            count = db.execute("SELECT COUNT(*) FROM notes WHERE id=?", ("note-1",)).fetchone()[0]
        if (audit["unresolved_locks"] != 1 or audit["business_outcome"] != "unknown"
                or audit["automatic_retry_safe"] is not False
                or count != int(scenario == "after_commit")):
            raise RuntimeError("Unexpected audit or storage outcome")
        return dict(exit_point=scenario, unresolved=audit["unresolved_locks"],
                    automatic_retry_safe=audit["automatic_retry_safe"], rows=count)


if __name__ == "__main__":
    variants = ("before_commit", "after_commit")
    if len(sys.argv) == 1:
        for variant in variants:
            print(json.dumps(demonstrate(variant)))
    elif (len(sys.argv) == 3 and sys.argv[1] == "--isolated" and sys.argv[2] in variants
          and sys.flags.isolated and not any(Path.cwd().iterdir())):
        isolated_writer(sys.argv[2])
    else:
        raise SystemExit("Run without arguments")
