"""Durable write-ahead journal: one JSON object per line, fsynced before use."""
import json
import os


def _fsync_dir(path):
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def encode(entry):
    return json.dumps(entry, separators=(",", ":"), sort_keys=True)


class Journal:
    def __init__(self, directory, name="journal.jsonl"):
        self.dir = directory
        self.path = os.path.join(directory, name)
        os.makedirs(directory, exist_ok=True)
        self._fh = None

    def load(self):
        """Return all intact entries; drop a torn trailing line left by a crash."""
        entries = []
        good = 0
        if os.path.exists(self.path):
            with open(self.path, "rb") as fh:
                for raw in fh:
                    try:
                        if not raw.endswith(b"\n"):
                            raise ValueError("torn")
                        entries.append(json.loads(raw))
                    except ValueError:
                        break
                    good += len(raw)
            if good != os.path.getsize(self.path):
                with open(self.path, "r+b") as fh:
                    fh.truncate(good)
                    fh.flush()
                    os.fsync(fh.fileno())
        self._open()
        return entries

    def _open(self):
        if self._fh:
            self._fh.close()
        self._fh = open(self.path, "ab")

    def append(self, entry):
        """Write one entry and fsync before returning."""
        self._fh.write(encode(entry).encode() + b"\n")
        self._fh.flush()
        os.fsync(self._fh.fileno())

    def rewrite(self, entries):
        """Atomically replace the whole journal with `entries`."""
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as fh:
            for entry in entries:
                fh.write(encode(entry).encode() + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        if self._fh:
            self._fh.close()
            self._fh = None
        os.replace(tmp, self.path)
        _fsync_dir(self.dir)
        self._open()
