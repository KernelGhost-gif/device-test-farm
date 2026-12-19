"""HTTP control plane with mutual-TLS support and scoped bearer authentication."""
from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import os
import re
import ssl
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import __version__
from .errors import AuthenticationError, ConflictError, DTFError, NotFoundError, ValidationError
from .models import parse_job_spec
from .security import constant_time_equal, issue_token, random_secret, verify_token
from .store import Store

LOG = logging.getLogger("dtf.controller")
MAX_JSON_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 50 * 1024 * 1024
AGENT_TTL_SECONDS = 900


class ControllerConfig:
    def __init__(self, store: Store, admin_token: str, enrollment_token: str,
                 signing_key: str | None = None, tls_enabled: bool = False) -> None:
        if len(admin_token.encode("utf-8")) < 24 or len(enrollment_token.encode("utf-8")) < 24:
            raise ValueError("administrator and enrollment credentials must each contain at least 24 bytes")
        self.store = store
        self.admin_token = admin_token
        self.enrollment_token = enrollment_token
        self.signing_key = signing_key or random_secret()
        if len(self.signing_key.encode("utf-8")) < 32:
            raise ValueError("DTF_SIGNING_KEY must contain at least 32 bytes")
        self.tls_enabled = tls_enabled


def _certificate_cn(connection: Any) -> str | None:
    try:
        certificate = connection.getpeercert()
        for group in certificate.get("subject", []):
            for key, value in group:
                if key == "commonName":
                    return value
    except Exception:
        return None
    return None


def make_server(host: str, port: int, config: ControllerConfig,
                certfile: str | None = None, keyfile: str | None = None,
                cafile: str | None = None) -> ThreadingHTTPServer:
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    if not loopback and not (certfile and keyfile and cafile):
        raise ValueError("non-loopback binds require TLS server certificate, private key, and client CA")
    if any((certfile, keyfile, cafile)) and not all((certfile, keyfile, cafile)):
        raise ValueError("TLS requires all of --tls-cert, --tls-key, and --tls-ca")

    class Handler(BaseHTTPRequestHandler):
        server_version = "DeviceTestFarm/" + __version__

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.info("%s - %s", self.address_string(), fmt % args)

        def _send(self, status: int, value: Any) -> None:
            encoded = json.dumps(value, separators=(",", ":"), default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(encoded)

        def _read_body(self, limit: int = MAX_JSON_BYTES) -> bytes:
            try:
                size = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                raise ValidationError("invalid Content-Length")
            if size < 0 or size > limit:
                raise ValidationError(f"request body exceeds {limit} bytes")
            body = self.rfile.read(size)
            if len(body) != size:
                raise ValidationError("incomplete request body")
            return body

        def _json_body(self) -> dict[str, Any]:
            raw = self._read_body()
            try:
                value = json.loads(raw.decode("utf-8")) if raw else {}
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValidationError("request body must be valid UTF-8 JSON") from exc
            if not isinstance(value, dict):
                raise ValidationError("request body must be a JSON object")
            return value

        @staticmethod
        def _validate_devices(devices: Any, *, allow_empty: bool = False) -> list[dict[str, Any]]:
            if not isinstance(devices, list) or len(devices) > 100 or (not allow_empty and not devices):
                minimum = "zero" if allow_empty else "one"
                raise ValidationError(f"agent must advertise {minimum} to 100 devices")
            seen_device_ids = set()
            for device in devices:
                if not isinstance(device, dict) or not all(k in device for k in ("device_id", "kind")):
                    raise ValidationError("each device requires device_id and kind")
                device_id = device.get("device_id")
                if not isinstance(device_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,180}", device_id):
                    raise ValidationError("device_id contains unsupported characters")
                if device_id in seen_device_ids:
                    raise ValidationError("duplicate device_id in agent inventory")
                seen_device_ids.add(device_id)
                if not isinstance(device.get("kind"), str) or not 1 <= len(device["kind"]) <= 80:
                    raise ValidationError("device kind must be a short string")
                for field in ("labels", "capabilities", "metadata"):
                    if field in device and not isinstance(device[field], dict):
                        raise ValidationError(f"device {field} must be a mapping")
            return devices

        def _bearer(self) -> str:
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                raise AuthenticationError("bearer token required")
            return header[7:].strip()

        def _admin(self) -> None:
            supplied = self._bearer()
            if not constant_time_equal(supplied, config.admin_token):
                raise AuthenticationError("invalid administrator token")

        def _agent(self, required_scope: str | None = None) -> dict[str, Any]:
            claims = verify_token(config.signing_key, self._bearer())
            if claims["role"] != "agent":
                raise AuthenticationError("agent token required")
            if required_scope and required_scope not in claims.get("scopes", []):
                raise AuthenticationError(f"agent token lacks the {required_scope!r} scope")
            if config.tls_enabled and _certificate_cn(self.connection) != claims["sub"]:
                raise AuthenticationError("mTLS client certificate identity does not match agent token")
            return claims

        def _dispatch(self) -> None:
            try:
                path = urllib.parse.urlsplit(self.path).path
                if self.command == "GET" and path == "/healthz":
                    self._send(200, {"ok": True, "version": __version__})
                    return
                if self.command == "GET" and path == "/dashboard":
                    dashboard_path = os.path.join(os.path.dirname(__file__), "dashboard.html")
                    with open(dashboard_path, "rb") as dashboard_file:
                        content = dashboard_file.read(256 * 1024 + 1)
                    if len(content) > 256 * 1024:
                        raise DTFError("dashboard asset exceeds size limit")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(content)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "DENY")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.end_headers()
                    self.wfile.write(content)
                    return
                if self.command == "POST" and path == "/v1/agents/register":
                    body = self._json_body()
                    if not constant_time_equal(str(body.get("enrollment_token", "")), config.enrollment_token):
                        raise AuthenticationError("invalid enrollment credential")
                    agent_id = str(body.get("agent_id", ""))
                    if not re.fullmatch(r"[A-Za-z0-9_.:-]{8,128}", agent_id):
                        raise ValidationError("agent_id must be 8-128 safe characters")
                    if config.tls_enabled and _certificate_cn(self.connection) != agent_id:
                        raise AuthenticationError("mTLS certificate commonName must match agent_id")
                    devices = self._validate_devices(body.get("devices", []))
                    inventory = body.get("inventory", {})
                    if not isinstance(inventory, dict):
                        raise ValidationError("inventory must be a mapping")
                    max_parallel = body.get("max_parallel", 1)
                    if not isinstance(max_parallel, int) or isinstance(max_parallel, bool) or not 1 <= max_parallel <= 32:
                        raise ValidationError("max_parallel must be an integer from 1 to 32")
                    config.store.register_agent(agent_id, str(body.get("name", "agent"))[:120], devices, inventory,
                                                max_parallel)
                    token = issue_token(config.signing_key, agent_id, "agent", AGENT_TTL_SECONDS, ["heartbeat", "lease", "result", "artifact", "renew"])
                    self._send(201, {"agent_id": agent_id, "token": token, "expires_in": AGENT_TTL_SECONDS})
                    return

                if path.startswith("/v1/agents/"):
                    if self.command == "POST" and path == "/v1/agents/renew":
                        claims = self._agent("renew")
                        agent_id = claims["sub"]
                        token = issue_token(config.signing_key, agent_id, "agent", AGENT_TTL_SECONDS,
                                            ["heartbeat", "lease", "result", "artifact", "renew"])
                        self._send(200, {"agent_id": agent_id, "token": token, "expires_in": AGENT_TTL_SECONDS})
                        return
                    if self.command == "POST" and path == "/v1/agents/heartbeat":
                        claims = self._agent("heartbeat")
                        agent_id = claims["sub"]
                        body = self._json_body()
                        devices = body.get("devices")
                        if devices is not None:
                            devices = self._validate_devices(devices, allow_empty=True)
                        inventory = body.get("inventory")
                        if inventory is not None and not isinstance(inventory, dict):
                            raise ValidationError("inventory must be a mapping")
                        active_jobs = body.get("active_jobs", [])
                        if not isinstance(active_jobs, list) or len(active_jobs) > 32:
                            raise ValidationError("active_jobs must contain at most 32 lease records")
                        for item in active_jobs:
                            if (not isinstance(item, dict) or set(item) != {"job_id", "lease_token"}
                                    or not isinstance(item["job_id"], str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", item["job_id"])
                                    or not isinstance(item["lease_token"], str) or not 32 <= len(item["lease_token"]) <= 128):
                                raise ValidationError("active_jobs entries require a job_id and lease_token")
                        config.store.heartbeat(agent_id, devices, inventory)
                        cancelled_jobs = []
                        for item in active_jobs:
                            active_job = item["job_id"]
                            try:
                                job = config.store.get_job(active_job)
                                if job["status"] == "running" and job["agent_id"] == agent_id:
                                    if job.get("cancel_requested"):
                                        cancelled_jobs.append(active_job)
                                    else:
                                        config.store.extend_lease(agent_id, active_job, item["lease_token"])
                                else:
                                    cancelled_jobs.append(active_job)
                            except (ConflictError, NotFoundError):
                                cancelled_jobs.append(active_job)
                        self._send(200, {"ok": True, "cancelled_jobs": cancelled_jobs})
                        return
                    if self.command == "GET" and path == "/v1/agents/next":
                        claims = self._agent("lease")
                        agent_id = claims["sub"]
                        self._send(200, config.store.claim_job(agent_id))
                        return
                    match = re.fullmatch(r"/v1/agents/jobs/([A-Za-z0-9-]+)/result", path)
                    if self.command == "POST" and match:
                        claims = self._agent("result")
                        agent_id = claims["sub"]
                        body = self._json_body()
                        job = config.store.finish_job(agent_id, match.group(1), body, self.headers.get("X-DTF-Lease-Token", ""))
                        self._send(200, job)
                        return
                    match = re.fullmatch(r"/v1/agents/jobs/([A-Za-z0-9-]+)/artifacts/([^/]+)", path)
                    if self.command == "PUT" and match:
                        claims = self._agent("artifact")
                        agent_id = claims["sub"]
                        content = self._read_body(MAX_ARTIFACT_BYTES)
                        digest = self.headers.get("X-DTF-SHA256", "")
                        name = urllib.parse.unquote(match.group(2))
                        artifact = config.store.add_artifact(agent_id, match.group(1), name, digest, content, self.headers.get("X-DTF-Lease-Token", ""))
                        self._send(201, artifact)
                        return
                    raise NotFoundError("agent endpoint not found")

                if path.startswith("/v1/admin/"):
                    self._admin()
                    if self.command == "POST" and path == "/v1/admin/jobs":
                        body = self._json_body()
                        spec = parse_job_spec(body.get("spec", body))
                        self._send(201, config.store.submit_job(spec))
                        return
                    if self.command == "GET" and path == "/v1/admin/jobs":
                        self._send(200, config.store.list_jobs())
                        return
                    if self.command == "GET" and path == "/v1/admin/devices":
                        self._send(200, config.store.list_devices())
                        return
                    if self.command == "GET" and path == "/v1/admin/inventory":
                        self._send(200, {"agents": config.store.list_agents(), "devices": config.store.list_devices()})
                        return
                    if self.command == "GET" and path == "/v1/admin/report":
                        self._send(200, {**config.store.report(), "agents": len(config.store.list_agents()),
                                         "artifacts": {job["job_id"]: config.store.list_artifacts(job["job_id"])
                                                       for job in config.store.list_jobs(100) if job["status"] in {"passed", "failed", "timed_out", "cancelled"}}})
                        return
                    if self.command == "GET" and path == "/v1/admin/audit":
                        self._send(200, config.store.audit_events())
                        return
                    match = re.fullmatch(r"/v1/admin/jobs/([A-Za-z0-9-]+)", path)
                    if self.command == "GET" and match:
                        job = config.store.get_job(match.group(1))
                        job["artifacts"] = config.store.list_artifacts(match.group(1))
                        self._send(200, job)
                        return
                    match = re.fullmatch(r"/v1/admin/jobs/([A-Za-z0-9-]+)/cancel", path)
                    if self.command == "POST" and match:
                        self._send(200, config.store.cancel_job(match.group(1)))
                        return
                    raise NotFoundError("administrator endpoint not found")

                raise NotFoundError("endpoint not found")
            except AuthenticationError as exc:
                self._send(401, {"error": str(exc)})
            except NotFoundError as exc:
                self._send(404, {"error": str(exc)})
            except (ValidationError, ValueError, TypeError) as exc:
                self._send(400, {"error": str(exc)})
            except ConflictError as exc:
                self._send(409, {"error": str(exc)})
            except Exception as exc:
                LOG.exception("request failed")
                self._send(500, {"error": "internal controller error"})

        do_GET = _dispatch
        do_POST = _dispatch
        do_PUT = _dispatch

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    httpd = Server((host, port), Handler)
    if certfile and keyfile and cafile:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        context.load_verify_locations(cafile=cafile)
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        config.tls_enabled = True
    return httpd
