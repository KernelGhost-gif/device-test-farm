"""Transactional SQLite persistence and fair, exclusive device leasing."""
from __future__ import annotations

import hashlib
import json
from contextlib import closing
import os
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .errors import ConflictError, NotFoundError
from .models import device_matches


def utc_now() -> float:
    return time.time()


class Store:
    def __init__(self, path: str, artifact_dir: str, lease_seconds: int = 45) -> None:
        self.path = path
        self.artifact_dir = Path(artifact_dir)
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.lease_seconds = lease_seconds
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=30000")
        return db

    def _init_db(self) -> None:
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL,
                max_parallel INTEGER NOT NULL DEFAULT 1, last_seen REAL NOT NULL,
                created_at REAL NOT NULL, last_assigned_at REAL, inventory_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
                kind TEXT NOT NULL, labels_json TEXT NOT NULL, capabilities_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL, online INTEGER NOT NULL DEFAULT 1,
                last_assigned_at REAL
            );
            CREATE INDEX IF NOT EXISTS devices_agent_online ON devices(agent_id, online);
            CREATE TABLE IF NOT EXISTS jobs (
                job_id TEXT PRIMARY KEY, name TEXT NOT NULL, spec_json TEXT NOT NULL,
                status TEXT NOT NULL, priority INTEGER NOT NULL, created_at REAL NOT NULL,
                updated_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL, agent_id TEXT, device_id TEXT,
                lease_expires_at REAL, result_json TEXT, error TEXT,
                cancel_requested INTEGER NOT NULL DEFAULT 0, lease_token_hash TEXT,
                FOREIGN KEY(agent_id) REFERENCES agents(agent_id)
            );
            CREATE INDEX IF NOT EXISTS jobs_queue ON jobs(status, priority DESC, created_at);
            CREATE INDEX IF NOT EXISTS jobs_agent ON jobs(agent_id, status);
            CREATE TABLE IF NOT EXISTS artifacts (
                artifact_id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
                name TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
                stored_path TEXT NOT NULL, created_at REAL NOT NULL,
                UNIQUE(job_id, name)
            );
            CREATE TABLE IF NOT EXISTS events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL,
                actor TEXT NOT NULL, action TEXT NOT NULL, job_id TEXT, details_json TEXT NOT NULL
            );
            """)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(jobs)")}
            if "cancel_requested" not in columns:
                db.execute("ALTER TABLE jobs ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0")
            if "lease_token_hash" not in columns:
                db.execute("ALTER TABLE jobs ADD COLUMN lease_token_hash TEXT")

    def _event(self, db: sqlite3.Connection, actor: str, action: str, job_id: str | None = None, details: Any = None) -> None:
        db.execute("INSERT INTO events(at,actor,action,job_id,details_json) VALUES(?,?,?,?,?)",
                   (utc_now(), actor, action, job_id, json.dumps(details or {}, sort_keys=True)))

    def register_agent(self, agent_id: str, name: str, devices: list[dict[str, Any]], inventory: dict[str, Any], max_parallel: int = 1) -> None:
        now = utc_now()
        with self._lock, closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            for d in devices:
                owner = db.execute("SELECT agent_id FROM devices WHERE device_id=?", (d["device_id"],)).fetchone()
                if owner and owner["agent_id"] != agent_id:
                    raise ConflictError(f"device ID {d['device_id']!r} is already registered to another agent")
            db.execute("INSERT INTO agents(agent_id,name,status,max_parallel,last_seen,created_at,inventory_json) VALUES(?,?,?,?,?,?,?) "
                       "ON CONFLICT(agent_id) DO UPDATE SET name=excluded.name,status='online',max_parallel=excluded.max_parallel,last_seen=excluded.last_seen,inventory_json=excluded.inventory_json",
                       (agent_id, name, "online", max(1, min(max_parallel, 32)), now, now, json.dumps(inventory)))
            current = {r[0] for r in db.execute("SELECT device_id FROM devices WHERE agent_id=?", (agent_id,)).fetchall()}
            incoming = {d["device_id"] for d in devices}
            db.execute("UPDATE devices SET online=0 WHERE agent_id=?", (agent_id,))
            for d in devices:
                db.execute("INSERT INTO devices(device_id,agent_id,kind,labels_json,capabilities_json,metadata_json,online) VALUES(?,?,?,?,?,?,1) "
                           "ON CONFLICT(device_id) DO UPDATE SET kind=excluded.kind,labels_json=excluded.labels_json,capabilities_json=excluded.capabilities_json,metadata_json=excluded.metadata_json,online=1",
                           (d["device_id"], agent_id, d["kind"], json.dumps(d.get("labels", {})),
                            json.dumps(d.get("capabilities", {})), json.dumps(d.get("metadata", {}))))
            for device_id in current - incoming:
                active = db.execute("SELECT 1 FROM jobs WHERE device_id=? AND status='running'", (device_id,)).fetchone()
                if not active:
                    db.execute("DELETE FROM devices WHERE device_id=? AND agent_id=?", (device_id, agent_id))
            self._event(db, agent_id, "agent.registered", details={"device_count": len(devices)})
            db.commit()

    def heartbeat(self, agent_id: str, devices: list[dict[str, Any]] | None = None, inventory: dict[str, Any] | None = None) -> None:
        now = utc_now()
        with self._lock, closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT agent_id FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
            if not row:
                raise NotFoundError("agent is not registered")
            db.execute("UPDATE agents SET status='online',last_seen=? WHERE agent_id=?", (now, agent_id))
            if inventory is not None:
                db.execute("UPDATE agents SET inventory_json=? WHERE agent_id=?", (json.dumps(inventory), agent_id))
            if devices is not None:
                current = {r[0] for r in db.execute("SELECT device_id FROM devices WHERE agent_id=?", (agent_id,)).fetchall()}
                incoming = {d["device_id"] for d in devices}
                db.execute("UPDATE devices SET online=0 WHERE agent_id=?", (agent_id,))
                for d in devices:
                    owner = db.execute("SELECT agent_id FROM devices WHERE device_id=?", (d["device_id"],)).fetchone()
                    if owner and owner["agent_id"] != agent_id:
                        raise ConflictError(f"device ID {d['device_id']!r} is already registered to another agent")
                    db.execute("INSERT INTO devices(device_id,agent_id,kind,labels_json,capabilities_json,metadata_json,online) VALUES(?,?,?,?,?,?,1) "
                               "ON CONFLICT(device_id) DO UPDATE SET agent_id=excluded.agent_id,kind=excluded.kind,labels_json=excluded.labels_json,capabilities_json=excluded.capabilities_json,metadata_json=excluded.metadata_json,online=1",
                               (d["device_id"], agent_id, d["kind"], json.dumps(d.get("labels", {})),
                                json.dumps(d.get("capabilities", {})), json.dumps(d.get("metadata", {}))))
                removed = current - incoming
                for device_id in removed:
                    active = db.execute("SELECT job_id FROM jobs WHERE device_id=? AND status='running'", (device_id,)).fetchone()
                    if not active:
                        db.execute("DELETE FROM devices WHERE device_id=?", (device_id,))
            db.commit()

    def submit_job(self, spec: dict[str, Any]) -> dict[str, Any]:
        now = utc_now()
        job_id = str(uuid.uuid4())
        with self._lock, closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO jobs(job_id,name,spec_json,status,priority,created_at,updated_at,max_attempts) VALUES(?,?,?,?,?,?,?,?)",
                       (job_id, spec["name"], json.dumps(spec), "queued", spec["priority"], now, now, spec["max_attempts"]))
            self._event(db, "admin", "job.queued", job_id, {"name": spec["name"]})
            db.commit()
        return self.get_job(job_id)

    def _expire_leases(self, db: sqlite3.Connection) -> None:
        now = utc_now()
        expired = db.execute("SELECT job_id,attempts,max_attempts,cancel_requested FROM jobs WHERE status='running' AND lease_expires_at<?", (now,)).fetchall()
        for row in expired:
            if row["cancel_requested"]:
                db.execute("UPDATE jobs SET status='cancelled',lease_expires_at=NULL,lease_token_hash=NULL,updated_at=?,error='lease expired while cancellation was pending' WHERE job_id=?",
                           (now, row["job_id"]))
                self._event(db, "scheduler", "job.cancelled_lease_expired", row["job_id"])
            elif row["attempts"] < row["max_attempts"]:
                db.execute("UPDATE jobs SET status='queued',agent_id=NULL,device_id=NULL,lease_expires_at=NULL,lease_token_hash=NULL,cancel_requested=0,updated_at=?,error='lease expired; requeued' WHERE job_id=?",
                           (now, row["job_id"]))
                self._event(db, "scheduler", "job.lease_expired_requeued", row["job_id"])
            else:
                db.execute("UPDATE jobs SET status='timed_out',lease_expires_at=NULL,lease_token_hash=NULL,updated_at=?,error='agent lease expired' WHERE job_id=?",
                           (now, row["job_id"]))
                self._event(db, "scheduler", "job.timed_out", row["job_id"])

    def claim_job(self, agent_id: str) -> dict[str, Any] | None:
        now = utc_now()
        with self._lock, closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            self._expire_leases(db)
            caller = db.execute("SELECT agent_id FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
            if not caller:
                raise NotFoundError("agent is not registered")
            # Heartbeat freshness gates scheduling: a stale agent must not keep receiving work.
            freshness = max(self.lease_seconds * 3, 30)
            db.execute("UPDATE agents SET status='offline' WHERE last_seen<?", (now - freshness,))
            db.execute("UPDATE devices SET online=0 WHERE agent_id IN (SELECT agent_id FROM agents WHERE status='offline')")
            jobs = db.execute("SELECT * FROM jobs WHERE status='queued' ORDER BY priority DESC,created_at ASC").fetchall()
            leased = {r[0] for r in db.execute("SELECT device_id FROM jobs WHERE status='running' AND lease_expires_at>?", (now,)).fetchall()}
            agents = db.execute("SELECT * FROM agents WHERE status='online' AND last_seen>? ORDER BY COALESCE(last_assigned_at,0),agent_id",
                                (now - freshness,)).fetchall()
            active_by_agent = {a["agent_id"]: db.execute("SELECT COUNT(*) FROM jobs WHERE agent_id=? AND status='running'",
                                                           (a["agent_id"],)).fetchone()[0] for a in agents}
            available_agents = {a["agent_id"]: a for a in agents if active_by_agent[a["agent_id"]] < a["max_parallel"]}
            all_devices = db.execute("SELECT * FROM devices WHERE online=1 ORDER BY COALESCE(last_assigned_at,0),device_id").fetchall()
            for job in jobs:
                spec = json.loads(job["spec_json"])
                candidates = []
                for device in all_devices:
                    if device["device_id"] in leased or device["agent_id"] not in available_agents:
                        continue
                    if device_matches(spec.get("selector", {}), {
                        "device_id": device["device_id"], "kind": device["kind"],
                        "labels": json.loads(device["labels_json"]), "capabilities": json.loads(device["capabilities_json"]),
                    }):
                        owner = available_agents[device["agent_id"]]
                        candidates.append((owner["last_assigned_at"] or 0, device["last_assigned_at"] or 0,
                                           device["device_id"], owner, device))
                if not candidates:
                    continue
                candidates.sort(key=lambda item: (item[0], item[1], item[2]))
                _, _, _, chosen_agent, chosen = candidates[0]
                # Do not let the fastest polling agent monopolize work eligible for another idle agent.
                if chosen_agent["agent_id"] != agent_id:
                    continue
                expires = now + self.lease_seconds
                lease_token = secrets.token_urlsafe(32)
                lease_token_hash = hashlib.sha256(lease_token.encode("utf-8")).hexdigest()
                db.execute("UPDATE jobs SET status='running',agent_id=?,device_id=?,attempts=attempts+1,lease_expires_at=?,lease_token_hash=?,cancel_requested=0,updated_at=? WHERE job_id=? AND status='queued'",
                           (agent_id, chosen["device_id"], expires, lease_token_hash, now, job["job_id"]))
                db.execute("UPDATE devices SET last_assigned_at=? WHERE device_id=?", (now, chosen["device_id"]))
                db.execute("UPDATE agents SET last_assigned_at=? WHERE agent_id=?", (now, agent_id))
                self._event(db, agent_id, "job.leased", job["job_id"], {"device_id": chosen["device_id"], "attempt": job["attempts"] + 1})
                db.commit()
                return {"job_id": job["job_id"], "spec": spec, "device": {
                    "device_id": chosen["device_id"], "kind": chosen["kind"],
                    "labels": json.loads(chosen["labels_json"]),
                    "capabilities": json.loads(chosen["capabilities_json"]),
                    "metadata": json.loads(chosen["metadata_json"]),
                }, "attempt": job["attempts"] + 1, "lease_expires_at": expires, "lease_token": lease_token}
            db.commit()
        return None

    def extend_lease(self, agent_id: str, job_id: str, lease_token: str) -> None:
        now = utc_now()
        token_hash = hashlib.sha256(lease_token.encode("utf-8")).hexdigest()
        with self._lock, closing(self._connect()) as db:
            result = db.execute("UPDATE jobs SET lease_expires_at=?,updated_at=? WHERE job_id=? AND agent_id=? AND status='running' AND cancel_requested=0 AND lease_expires_at>? AND lease_token_hash=?",
                                (now + self.lease_seconds, now, job_id, agent_id, now, token_hash))
            if result.rowcount != 1:
                raise ConflictError("job lease is not owned by this agent")

    def finish_job(self, agent_id: str, job_id: str, result: dict[str, Any], lease_token: str) -> dict[str, Any]:
        status = result.get("status")
        if status not in {"passed", "failed", "cancelled", "timed_out"}:
            raise ConflictError("invalid terminal job status")
        with self._lock, closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status,agent_id,device_id,attempts,lease_expires_at,lease_token_hash,cancel_requested FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if not row:
                raise NotFoundError("job not found")
            token_hash = hashlib.sha256(lease_token.encode("utf-8")).hexdigest()
            if (row["agent_id"] != agent_id or row["status"] != "running"
                    or row["lease_token_hash"] != token_hash or row["lease_expires_at"] is None
                    or row["lease_expires_at"] <= utc_now()):
                raise ConflictError("agent does not own the current, unexpired lease for this job")
            if result.get("device_id") != row["device_id"]:
                raise ConflictError("result device_id does not match the leased device")
            if row["cancel_requested"]:
                status = "cancelled"
                result = {**result, "status": "cancelled"}
            now = utc_now()
            db.execute("UPDATE jobs SET status=?,result_json=?,updated_at=?,lease_expires_at=NULL,lease_token_hash=NULL,cancel_requested=0,error=NULL WHERE job_id=?",
                       (status, json.dumps(result), now, job_id))
            self._event(db, agent_id, f"job.{status}", job_id, {"device_id": result.get("device_id")})
            db.commit()
        return self.get_job(job_id)

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        with self._lock, closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status,cancel_requested FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if not row:
                raise NotFoundError("job not found")
            if row["status"] == "queued":
                db.execute("UPDATE jobs SET status='cancelled',updated_at=?,error='cancelled by administrator' WHERE job_id=?",
                           (utc_now(), job_id))
                self._event(db, "admin", "job.cancelled", job_id)
            elif row["status"] == "running" and not row["cancel_requested"]:
                # Keep the lease until the agent stops the job and acknowledges cancellation.
                db.execute("UPDATE jobs SET cancel_requested=1,updated_at=?,error='cancellation requested by administrator' WHERE job_id=?",
                           (utc_now(), job_id))
                self._event(db, "admin", "job.cancel_requested", job_id)
            db.commit()
        return self.get_job(job_id)

    def get_job(self, job_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if not row:
                raise NotFoundError("job not found")
            return self._job_row(row)

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (max(1, min(limit, 500)),)).fetchall()
            return [self._job_row(r) for r in rows]

    @staticmethod
    def _job_row(row: sqlite3.Row) -> dict[str, Any]:
        return {"job_id": row["job_id"], "name": row["name"], "status": row["status"],
                "priority": row["priority"], "created_at": row["created_at"], "updated_at": row["updated_at"],
                "attempts": row["attempts"], "max_attempts": row["max_attempts"], "agent_id": row["agent_id"],
                "cancel_requested": bool(row["cancel_requested"]),
                "device_id": row["device_id"], "lease_expires_at": row["lease_expires_at"],
                "spec": json.loads(row["spec_json"]),
                "result": json.loads(row["result_json"]) if row["result_json"] else None, "error": row["error"]}

    def list_devices(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT d.*,a.name AS agent_name FROM devices d JOIN agents a USING(agent_id) ORDER BY d.kind,d.device_id").fetchall()
        return [{"device_id": r["device_id"], "agent_id": r["agent_id"], "agent_name": r["agent_name"],
                 "kind": r["kind"], "labels": json.loads(r["labels_json"]), "capabilities": json.loads(r["capabilities_json"]),
                 "metadata": json.loads(r["metadata_json"]), "online": bool(r["online"])} for r in rows]

    def list_agents(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM agents ORDER BY name").fetchall()
        return [{"agent_id": r["agent_id"], "name": r["name"], "status": r["status"],
                 "max_parallel": r["max_parallel"], "last_seen": r["last_seen"],
                 "inventory": json.loads(r["inventory_json"])} for r in rows]

    def add_artifact(self, agent_id: str, job_id: str, name: str, sha256: str, content: bytes, lease_token: str) -> dict[str, Any]:
        from pathlib import PurePosixPath
        safe_name = name.replace("\\", "/")
        artifact_path = PurePosixPath(safe_name)
        if (not safe_name or artifact_path.is_absolute() or any(part in {"", ".", ".."} for part in artifact_path.parts)
                or len(safe_name) > 240 or len(artifact_path.parts) > 8):
            raise ConflictError("invalid artifact name")
        safe_name = artifact_path.as_posix()
        actual = hashlib.sha256(content).hexdigest()
        if actual != sha256:
            raise ConflictError("artifact SHA-256 does not match uploaded content")
        with self._lock, closing(self._connect()) as db:
            row = db.execute("SELECT status,agent_id,lease_token_hash,lease_expires_at,cancel_requested FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if not row:
                raise NotFoundError("job not found")
            token_hash = hashlib.sha256(lease_token.encode("utf-8")).hexdigest()
            if (row["agent_id"] != agent_id or row["status"] != "running" or row["lease_token_hash"] != token_hash
                    or row["lease_expires_at"] is None or row["lease_expires_at"] <= utc_now() or row["cancel_requested"]):
                raise ConflictError("agent does not own the current, active lease for this job")
            if db.execute("SELECT 1 FROM artifacts WHERE job_id=? AND name=?", (job_id, safe_name)).fetchone():
                raise ConflictError("artifact name already exists for this job")
            artifact_id = str(uuid.uuid4())
            file_name = f"{job_id}-{artifact_id}-{artifact_path.name}"
            path = self.artifact_dir / file_name
            with path.open("xb") as artifact_file:
                artifact_file.write(content)
            db.execute("INSERT INTO artifacts(artifact_id,job_id,name,sha256,size,stored_path,created_at) VALUES(?,?,?,?,?,?,?)",
                       (artifact_id, job_id, safe_name, sha256, len(content), str(path), utc_now()))
            self._event(db, agent_id, "artifact.uploaded", job_id, {"name": safe_name, "sha256": sha256, "size": len(content)})
            return {"artifact_id": artifact_id, "name": safe_name, "sha256": sha256, "size": len(content)}

    def list_artifacts(self, job_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT artifact_id,name,sha256,size,created_at FROM artifacts WHERE job_id=? ORDER BY created_at", (job_id,)).fetchall()
        return [dict(r) for r in rows]

    def report(self) -> dict[str, Any]:
        with closing(self._connect()) as db:
            counts = {r["status"]: r["n"] for r in db.execute("SELECT status,COUNT(*) AS n FROM jobs GROUP BY status")}
            device_counts = {r["kind"]: {"total": r["n"], "online": r["online"]} for r in db.execute("SELECT kind,COUNT(*) AS n,SUM(online) AS online FROM devices GROUP BY kind")}
            events = db.execute("SELECT action,COUNT(*) AS n FROM events GROUP BY action ORDER BY n DESC LIMIT 20").fetchall()
            completed = db.execute("SELECT status,spec_json,result_json FROM jobs WHERE result_json IS NOT NULL").fetchall()
        groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        for row in completed:
            result = json.loads(row["result_json"])
            device = result.get("device", {})
            metadata = device.get("metadata", {})
            capabilities = device.get("capabilities", {})
            spec = json.loads(row["spec_json"])
            key = (device.get("kind", "unknown"), metadata.get("model") or metadata.get("hardware_model") or "unknown",
                   capabilities.get("arch", "unknown"), str(spec.get("metadata", {}).get("software_version", "unspecified")))
            group = groups.setdefault(key, {"device_kind": key[0], "hardware_model": key[1], "architecture": key[2],
                                             "software_version": key[3], "jobs": 0, "passed": 0, "failed": 0,
                                             "total_duration_seconds": 0.0})
            group["jobs"] += 1
            group["passed"] += int(row["status"] == "passed")
            group["failed"] += int(row["status"] in {"failed", "timed_out"})
            group["total_duration_seconds"] += float(result.get("duration_seconds", 0))
        comparisons = []
        for group in groups.values():
            group["average_duration_seconds"] = round(group["total_duration_seconds"] / group["jobs"], 3)
            group["total_duration_seconds"] = round(group["total_duration_seconds"], 3)
            comparisons.append(group)
        comparisons.sort(key=lambda item: (item["device_kind"], item["hardware_model"], item["software_version"]))
        return {"jobs": counts, "devices": device_counts, "event_totals": {r["action"]: r["n"] for r in events},
                "hardware_software_comparisons": comparisons}

    def audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM events ORDER BY event_id DESC LIMIT ?", (max(1, min(limit, 1000)),)).fetchall()
        return [{"at": r["at"], "actor": r["actor"], "action": r["action"], "job_id": r["job_id"], "details": json.loads(r["details_json"])} for r in rows]
