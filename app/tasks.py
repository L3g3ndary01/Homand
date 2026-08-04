"""In-process background job manager with WebSocket streaming."""
import asyncio
import threading
import uuid
from datetime import datetime

_LOOP = None


def set_loop(loop):
    global _LOOP
    _LOOP = loop


class TaskManager:
    def __init__(self):
        self.jobs = {}
        self._subs = {}  # channel -> set of websockets
        self._lock = threading.Lock()

    # ---------- jobs ----------
    def create_job(self, jtype, title, target=None):
        jid = uuid.uuid4().hex[:12]
        job = {
            "id": jid,
            "type": jtype,
            "title": title,
            "target": target,
            "status": "running",
            "progress": "",
            "created_at": datetime.utcnow().isoformat() + "Z",
            "finished_at": None,
            "error": None,
        }
        with self._lock:
            self.jobs[jid] = job
            self._subs.setdefault(jid, set())
            self._subs.setdefault("global", set())
        self.emit("global", {"type": "job_list"})
        return jid, job

    def submit(self, jid, fn):
        def wrapper():
            job = self.jobs[jid]
            try:
                fn(jid, job)
                if job.get("cancel"):
                    job["status"] = "cancelled"
                else:
                    job["status"] = "completed"
            except Exception as e:  # noqa
                job["status"] = "failed"
                job["error"] = str(e)
            job["finished_at"] = datetime.utcnow().isoformat() + "Z"
            self.emit(jid, {"type": "status", "status": job["status"], "error": job.get("error")})
            self.emit("global", {"type": "job_list"})

        t = threading.Thread(target=wrapper, daemon=True)
        t.start()
        return t

    def cancel(self, jid):
        job = self.jobs.get(jid)
        if job:
            job["cancel"] = True
            self.emit(jid, {"type": "log", "text": "\n[!] Cancellation requested...\n"})

    def get_job(self, jid):
        job = self.jobs.get(jid)
        return self._public(job) if job else None

    def list_jobs(self):
        jobs = [self.jobs[k] for k in sorted(self.jobs, key=lambda x: self.jobs[x]["created_at"], reverse=True)]
        return [self._public(j) for j in jobs]

    @staticmethod
    def _public(job):
        """Job dict safe to send over the API: never leaks secrets or internals."""
        out = dict(job)
        out.pop("_sudo", None)
        out.pop("cancel", None)
        return out

    # ---------- streaming ----------
    def subscribe(self, channel, ws):
        with self._lock:
            self._subs.setdefault(channel, set()).add(ws)

    def unsubscribe(self, channel, ws):
        with self._lock:
            self._subs.get(channel, set()).discard(ws)

    def emit(self, channel, data):
        # Persist per-job events so late WebSocket connections and the
        # polling fallback can replay them (steps/logs are already stored).
        if channel != "global" and self.jobs.get(channel) is not None:
            job = self.jobs[channel]
            buf = job.setdefault("events", [])
            buf.append(data)
            if len(buf) > 200:
                del buf[: len(buf) - 200]
        if _LOOP is None:
            return
        with self._lock:
            subs = list(self._subs.get(channel, set()))
        for ws in subs:
            try:
                asyncio.run_coroutine_threadsafe(ws.send_json(data), _LOOP)
            except Exception:
                pass

    def log(self, jid, text):
        job = self.jobs.get(jid)
        if job is not None:
            buf = job.setdefault("log", [])
            buf.append(text)
            if len(buf) > 4000:
                del buf[: len(buf) - 4000]
        self.emit(jid, {"type": "log", "text": text})

    def step(self, jid, text):
        job = self.jobs.get(jid)
        if job is not None:
            buf = job.setdefault("steps", [])
            buf.append(text)
        self.emit(jid, {"type": "step", "text": text})


tasks = TaskManager()
