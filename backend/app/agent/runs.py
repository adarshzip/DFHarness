"""Thread-safe stop and live steering controls for active agent runs."""

from __future__ import annotations

import queue
import threading
import uuid


class RunControl:
    """Per-run control handle for stop requests and mid-run steering."""

    def __init__(self, run_id: str, case_name: str) -> None:
        self.run_id = run_id
        self.case_name = case_name
        self._stop_event = threading.Event()
        self._interrupt = threading.Event()
        self.persist_steering = None
        self._steer_queue: queue.Queue[str] = queue.Queue()

    def request_stop(self) -> None:
        self._stop_event.set()
        self._interrupt.set()

    def request_pause(self):
        self._interrupt.set()

    def interrupted(self):
        return self._interrupt.is_set()

    def wait(self, seconds):
        self._interrupt.wait(seconds)

    def is_stopped(self) -> bool:
        return self._stop_event.is_set()

    def add_steering(self, instruction: str) -> None:
        cleaned = instruction.strip()
        if not cleaned:
            raise ValueError("Steering instruction cannot be empty")
        if self.interrupted():
            raise ValueError("Investigation is ending")
        if self.persist_steering:
            self.persist_steering(cleaned)
        else:
            self._steer_queue.put(cleaned)

    def drain_steering(self) -> list[str]:
        items: list[str] = []
        while True:
            try:
                items.append(self._steer_queue.get_nowait())
            except queue.Empty:
                break
        return items


class RunManager:
    """Registry of currently active streaming agent runs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, RunControl] = {}

    def create(
        self, case_name: str, resume_id: str | None = None, exclusive: bool = False
    ) -> RunControl:
        run_id = resume_id or str(uuid.uuid4())
        control = RunControl(run_id=run_id, case_name=case_name)
        with self._lock:
            if run_id in self._runs or (
                exclusive and any(c.case_name == case_name for c in self._runs.values())
            ):
                raise ValueError("An investigation is already running for this case")
            self._runs[run_id] = control
        return control

    def get(self, run_id: str, case_name: str) -> RunControl:
        with self._lock:
            control = self._runs.get(run_id)
        if control is None or control.case_name != case_name:
            raise FileNotFoundError(f"Active run not found: {run_id}")
        return control

    def remove(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)
