"""SQLite checkpoints. Commit a tool intent before dispatch and its result before SSE."""

import json
from contextlib import closing, contextmanager

from app.case_store import _utc_now_iso


class Journal:
    def __init__(self, store, case):
        self.store = store
        self.case = case

    @contextmanager
    def transaction(self):
        with closing(self.store._open_sqlite(self.case)[1]) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS investigation (
                id TEXT PRIMARY KEY, case_id TEXT UNIQUE, payload TEXT, steering TEXT DEFAULT '[]')""")
            db.execute("""CREATE TABLE IF NOT EXISTS investigation_history (
                run_id TEXT, timestamp_utc TEXT, event TEXT, step INTEGER)""")
            yield db

    def read(self):
        with self.transaction() as db:
            row = db.execute("SELECT * FROM investigation").fetchone()
            if row:
                return json.loads(row["payload"]), json.loads(row["steering"])
        return None, []

    def info(self):
        state, pending = self.read()
        if not state:
            return None
        return {
            **{
                k: state[k]
                for k in (
                    "id",
                    "provider",
                    "model",
                    "step",
                    "requests",
                    "input",
                    "output",
                    "message",
                    "max_steps",
                    "reason",
                    "inflight",
                    "thinking_level",
                )
            },
            "pending": pending,
            "completed": len(state["trace"]),
        }

    def record(self, db, state, event):
        db.execute(
            "INSERT INTO investigation_history VALUES (?,?,?,?)",
            (state["id"], _utc_now_iso(), event, state["step"]),
        )

    def message(self, db, state, role, content, trace=None):
        now = _utc_now_iso()
        cur = db.execute(
            """INSERT INTO messages
            (case_id, role, content, tool_calls_json, timestamp_utc) VALUES (?,?,?,?,?)""",
            (
                state["case_id"],
                role,
                content,
                json.dumps(trace, default=str) if trace else None,
                now,
            ),
        )
        return dict(
            id=cur.lastrowid,
            case_id=state["case_id"],
            role=role,
            content=content,
            tool_calls=trace or [],
            timestamp_utc=now,
        )

    def start(self, state):
        with self.transaction() as db:
            db.execute(
                "INSERT INTO investigation(id,case_id,payload) VALUES (?,?,?)",
                (state["id"], state["case_id"], json.dumps(state)),
            )
            self.message(db, state, "user", state["message"])
            self.record(db, state, "started")

    def queue(self, run_id, instruction):
        with self.transaction() as db:
            row = db.execute("SELECT steering FROM investigation WHERE id=?", (run_id,)).fetchone()
            if not row:
                raise ValueError("Run ended before steering was queued")
            db.execute(
                "UPDATE investigation SET steering=? WHERE id=?",
                (json.dumps(json.loads(row[0]) + [instruction]), run_id),
            )

    def apply_steering(self, state):
        with self.transaction() as db:
            applied = json.loads(
                db.execute(
                    "SELECT steering FROM investigation WHERE id=?", (state["id"],)
                ).fetchone()[0]
            )
            for instruction in applied:
                text = f"[Analyst steering]: {instruction}"
                state["conversation"].append(dict(role="user", content=text))
                self.message(db, state, "user", text)
            if applied:
                db.execute(
                    "UPDATE investigation SET steering='[]', payload=? WHERE id=?",
                    (json.dumps(state, default=str), state["id"]),
                )
            return applied

    def save(self, state, event=None, result=None):
        with self.transaction() as db:
            if result and result.get("audit_id"):
                db.execute(
                    "CREATE TABLE IF NOT EXISTS audit_results (audit_id INTEGER PRIMARY KEY, payload TEXT)"
                )
                db.execute(
                    "INSERT OR IGNORE INTO audit_results VALUES (?,?)",
                    (result["audit_id"], json.dumps(result, default=str)),
                )
            if event:
                self.record(db, state, event)
            if not db.execute(
                "UPDATE investigation SET payload=? WHERE id=?",
                (json.dumps(state, default=str), state["id"]),
            ).rowcount:
                raise ValueError("Investigation is no longer current")

    def finish(self, state, content, event):
        with self.transaction() as db:
            row = db.execute(
                "SELECT steering FROM investigation WHERE id=?", (state["id"],)
            ).fetchone()
            if not row:
                raise ValueError("Investigation already ended")
            pending = json.loads(row[0])
            if pending:
                content += "\n\nSteering not applied:\n" + "\n".join(pending)
            saved = self.message(db, state, "assistant", content, state["trace"])
            self.record(db, state, event)
            db.execute("DELETE FROM investigation WHERE id=?", (state["id"],))
            return saved
