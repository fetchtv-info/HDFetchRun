"""Ordered JSONL event log - one line per thing that happened, arrival order."""
import json
import time
from datetime import datetime, timezone


class EventLog:
    """JSONL on disk, plus a bounded ring the wizard can display."""

    KEEP = 2000

    def __init__(self, path=None, echo=True):
        self.path = path
        self.echo = echo
        self.seq = 0
        self.stream = open(path, "a", encoding="utf-8") if path else None
        self.ring = []

    def log(self, kind, **fields):
        self.seq += 1
        rec = {"seq": self.seq, "t_mono_ns": time.monotonic_ns(),
               "t_utc": datetime.now(timezone.utc).isoformat(), "kind": kind}
        rec.update(fields)
        line = json.dumps(rec, separators=(",", ":"))
        if self.echo:
            print(line, flush=True)
        if self.stream:
            self.stream.write(line + "\n")
            self.stream.flush()
        self.ring.append(rec)
        if len(self.ring) > self.KEEP:
            del self.ring[:len(self.ring) - self.KEEP]

    def recent(self, n=40):
        return self.ring[-n:]

    def close(self):
        if self.stream:
            self.stream.close()