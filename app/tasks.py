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
            for child in list(job.get("children", []) or []):
                self.cancel(child)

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
        for k in ("_sudo", "cancel", "children", "_parent", "_findings", "_finding_keys", "_events"):
            out.pop(k, None)
        return out

    def ancestors(self, jid):
        """[jid, parent, grandparent, ...] for linked child jobs."""
        chain, seen, cur = [], set(), jid
        while cur and cur not in seen:
            seen.add(cur)
            job = self.jobs.get(cur)
            if job is None:
                break
            chain.append(cur)
            cur = job.get("_parent")
        return chain

    def emit_tree(self, jid, data):
        """Emit an event on a job and on every parent job (live in Autopilot)."""
        for cid in self.ancestors(jid):
            self.emit(cid, data)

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
            if len(buf) > 800:
                del buf[: len(buf) - 800]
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
        # Let an Autopilot job show child tool output live. These lightweight
        # events go only to ancestor jobs, not to this job's own buffer.
        for cid in self.ancestors(jid)[1:]:
            cjob = self.jobs.get(cid)
            if cjob is None:
                continue
            ev = {"type": "task_log", "text": text}
            buf = cjob.setdefault("events", [])
            buf.append(ev)
            if len(buf) > 800:
                del buf[: len(buf) - 800]
            if _LOOP is not None:
                with self._lock:
                    subs = list(self._subs.get(cid, set()))
                for ws in subs:
                    try:
                        asyncio.run_coroutine_threadsafe(ws.send_json(ev), _LOOP)
                    except Exception:
                        pass

    def step(self, jid, text):
        job = self.jobs.get(jid)
        if job is not None:
            buf = job.setdefault("steps", [])
            buf.append(text)
        self.emit(jid, {"type": "step", "text": text})


tasks = TaskManager()
