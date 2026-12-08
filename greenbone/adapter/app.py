"""Narrow HTTP bridge from SecurityIQ to Greenbone's local GMP socket.

The bridge owns GMP/XML details and exposes only SecurityIQ's scan lifecycle;
it is deliberately not a generic remote GMP proxy.
"""
from contextlib import contextmanager
import json
import hashlib
import logging
import os
import re
import stat
import xml.etree.ElementTree as ET

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import GMPv227

app = FastAPI(title="SecurityIQ Greenbone adapter")
logger = logging.getLogger("securityiq.greenbone")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper(), format="%(message)s")


class GmpUnavailable(RuntimeError):
    """The adapter could not reach or authenticate to gvmd over its socket."""


class ProfileResolutionError(ValueError):
    """A SecurityIQ profile cannot be safely resolved to a live GVM config."""

    def __init__(self, code, message, profile, available_configs, configured_id=None):
        super().__init__(message)
        self.code = code
        self.profile = profile
        self.available_configs = available_configs
        self.configured_id = configured_id

    def detail(self):
        # This is intentionally useful to the SecurityIQ API, but contains no
        # credentials, target data, or GMP socket details.
        return {
            "code": self.code,
            "message": str(self),
            "profile": self.profile,
            "configuredConfigId": self.configured_id,
        }


def event(event_name, **fields):
    """Emit one machine-readable lifecycle event without credentials or report data."""
    logger.info(json.dumps({"event": event_name, **fields}, default=str, sort_keys=True))


def socket_details():
    path = os.getenv("GVM_SOCKET", "/run/gvmd/gvmd.sock")
    return {"socket": path, "socketExists": os.path.exists(path), "socketIsSocket": os.path.exists(path) and stat_is_socket(path)}


def stat_is_socket(path):
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


def _local(element):
    return element.tag.rsplit("}", 1)[-1]

def _text(element, name, default=""):
    child = next(
        (item for item in element if _local(item) == name),
        None,
    )

    if child is None:
        child = next(
            (item for item in element.iter() if _local(item) == name),
            None,
        )

    return (child.text or default).strip() if child is not None else default


def _children(root, name):
    return [item for item in root.iter() if _local(item) == name and item.attrib.get("id")]


def _xml(response):
    return ET.fromstring(str(response))


@contextmanager
def session():
    username, password = os.getenv("GVM_USERNAME"), os.getenv("GVM_PASSWORD")
    if not username or not password:
        raise GmpUnavailable("GVM_USERNAME and GVM_PASSWORD must be configured")
    details = socket_details()
    if not details["socketIsSocket"]:
        raise GmpUnavailable(f"GMP socket is unavailable at {details['socket']}")
    try:
        with GMPv227(UnixSocketConnection(path=details["socket"])) as gmp:
            gmp.authenticate(username, password)
            yield gmp
    except Exception as exc:
        raise GmpUnavailable(f"GMP connection/authentication failed via {details['socket']}: {exc}") from exc


def _name(item):
    return _text(item, "name")


def _profile_config(gmp, profile):
    configs = _children(_xml(gmp.get_scan_configs()), "config")
    available = [{"id": item.attrib["id"], "name": _name(item)} for item in configs]

    # These are installed GVM Community Edition configurations. Match their
    # exact names so a similarly named custom configuration cannot silently
    # change the meaning of an existing SecurityIQ profile.
    built_in_names = {
        "discovery": "discovery",
        "full_and_fast": "full and fast",
    }
    if profile in built_in_names:
        config = next((item for item in configs if _name(item).lower().replace("_", " ") == built_in_names[profile]), None)
        if config is None:
            raise ProfileResolutionError(
                "greenbone_configuration_unavailable",
                f"The installed Greenbone configuration for '{profile}' is unavailable",
                profile, available,
            )
        event("gmp.scan.profile.resolved", requestedProfile=profile,
              resolvedConfigName=_name(config), resolvedConfigId=config.attrib["id"])
        return config

    if profile != "full_and_deep":
        raise ProfileResolutionError("invalid_scan_profile", "The requested scan profile is not supported", profile, available)

    # Greenbone CE does not ship a "Full and deep" configuration. It must be a
    # deliberately provisioned custom configuration; accepting a fuzzy name
    # match here caused a missing config to be reported as an adapter 503.
    configured_id = os.getenv("GREENBONE_FULL_AND_DEEP_CONFIG_ID", "").strip()
    if not configured_id:
        raise ProfileResolutionError(
            "greenbone_configuration_unavailable",
            "Full and deep requires a provisioned Greenbone configuration ID",
            profile, available,
        )
    config = next((item for item in configs if item.attrib["id"] == configured_id), None)
    if config is None:
        raise ProfileResolutionError(
            "greenbone_configuration_unavailable",
            "The configured Full and deep Greenbone configuration is not installed",
            profile, available, configured_id,
        )
    event("gmp.scan.profile.resolved", requestedProfile=profile,
          resolvedConfigName=_name(config), resolvedConfigId=configured_id)
    return config


def _port_list(gmp):
    lists = _children(_xml(gmp.get_port_lists()), "port_list")
    for needle in ("all iana assigned tcp", "all tcp and nmap top 100 udp", "all tcp"):
        item = next((entry for entry in lists if needle in _name(entry).lower()), None)
        if item is not None:
            return item
    if not lists:
        raise ValueError("Greenbone has no port lists")
    return lists[0]


def _scanner(gmp):
    scanners = _children(_xml(gmp.get_scanners()), "scanner")
    for needle in ("openvas default", "openvas"):
        item = next((entry for entry in scanners if needle in _name(entry).lower()), None)
        if item is not None:
            return item
    if not scanners:
        raise ValueError("Greenbone has no scanner")
    return scanners[0]


def _target(gmp, name, host, port_list_id, credential_ref=None, credential_type=None):
    credential_args = {}
    if credential_ref:
        credential_key = {"ssh": "ssh_credential_id", "smb": "smb_credential_id"}.get(credential_type)
        if not credential_key:
            raise ValueError("Greenbone credential type must be ssh or smb")
        credential_args[credential_key] = credential_ref

    # A target referenced by completed tasks can be immutable in gvmd.  Bind a
    # deterministic target name to its effective host/port-list/credential
    # tuple instead of silently ignoring a failed modify_target response.
    fingerprint = hashlib.sha256(
        f"{host}\0{port_list_id}\0{credential_type or ''}\0{credential_ref or ''}".encode()
    ).hexdigest()[:12]
    resolved_name = f"{name}-{fingerprint}"
    targets = _children(_xml(gmp.get_targets()), "target")
    existing = next((item for item in targets if _name(item) == resolved_name), None)
    if existing is not None:
        return existing.attrib["id"], False
    response = _xml(gmp.create_target(name=resolved_name, hosts=[host], port_list_id=port_list_id, **credential_args))
    target_id = response.attrib.get("id")
    if not target_id:
        raise RuntimeError(f"Greenbone did not create target '{name}'")
    return target_id, True


def _safe_target_name(device_id):
    return "SecurityIQ-" + re.sub(r"[^A-Za-z0-9_.-]", "-", device_id)[:120]


class ScanCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=180)
    device_id: str = Field(min_length=1, max_length=160)
    target: str = Field(min_length=1, max_length=255)
    scan_profile: str
    credential_ref: str | None = Field(default=None, max_length=255)
    credential_type: str | None = None


def task_snapshot(task_id):
    with session() as gmp:
        root = _xml(gmp.get_task(task_id))
    status = _text(root, "status", "unknown")
    progress_text = _text(root, "progress", "0")
    report = next((e.attrib["id"] for e in root.iter() if _local(e) == "report" and e.attrib.get("id")), None)
    progress = int(progress_text) if progress_text.isdigit() else 0
    # gvmd reports a finished task as "Done" while retaining its last numeric
    # progress as 0. SecurityIQ must not make a completed report look pending.
    if status.lower() in {"done", "completed"}:
        progress = 100
    return status, progress, report


def normalized_report(report_id):
    with session() as gmp:
        root = _xml(gmp.get_report(report_id, details=True))
    findings = []
    for result in root.iter():
        if _local(result) != "result":
            continue
        nvt = next((e for e in result if _local(e) == "nvt"), None)
        nvt_values = {_local(e): (e.text or "").strip() for e in nvt} if nvt is not None else {}
        severity_text = _text(result, "severity") or nvt_values.get("cvss_base", "0")
        try:
            score = float(severity_text)
        except ValueError:
            score = 0
        description = _text(result, "description")
        cve_match = re.search(r"CVE-\d{4}-\d{4,}", nvt_values.get("cve", "") + " " + description, re.I)
        port = _text(result, "port").split("/", 1)[0]
        findings.append({
            "externalId": result.attrib.get("id"), "cve": cve_match.group(0).upper() if cve_match else None,
            "name": _text(result, "name") or nvt_values.get("name") or "Unnamed finding", "cvss": score,
            "severity": "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score else "info",
            "description": description or None, "component": nvt_values.get("family") or None,
            "port": int(port) if port.isdigit() else None, "host": _text(result, "host") or None,
        })
    return findings


@app.get("/health")
def health():
    try:
        with session() as gmp:
            version = _text(_xml(gmp.get_version()), "version", "available")
        event("gmp.health.available", version=version, **socket_details())
        return {"status": "ok", "gmp": "available", "version": version, **socket_details()}
    except Exception as exc:
        event("gmp.health.unavailable", error=str(exc), **socket_details())
        raise HTTPException(503, str(exc)) from exc


@app.get("/gmp/resources")
def resources():
    try:
        with session() as gmp:
            configs = _children(_xml(gmp.get_scan_configs()), "config")
            ports = _children(_xml(gmp.get_port_lists()), "port_list")
            scanners = _children(_xml(gmp.get_scanners()), "scanner")
        response = {"configs": [{"id": x.attrib["id"], "name": _name(x)} for x in configs], "portLists": [{"id": x.attrib["id"], "name": _name(x)} for x in ports], "scanners": [{"id": x.attrib["id"], "name": _name(x), "status": _text(x, "status", "unknown")} for x in scanners]}
        event("gmp.scanner.status", scannerCount=len(scanners), scanners=response["scanners"])
        return response
    except Exception as exc:
        event("gmp.resources.failed", error=str(exc), **socket_details())
        raise HTTPException(503, str(exc)) from exc


@app.post("/gmp/scans")
def create_scan(request: ScanCreateRequest):
    """Resolve live resources, reuse one target per device, and create a task."""
    try:
        event("gmp.scan.creation.requested", name=request.name, deviceId=request.device_id, target=request.target, profile=request.scan_profile)
        with session() as gmp:
            config = _profile_config(gmp, request.scan_profile)
            ports = _port_list(gmp)
            scanner = _scanner(gmp)
            target_name = _safe_target_name(request.device_id)
            target_id, target_created = _target(gmp, target_name, request.target, ports.attrib["id"], request.credential_ref, request.credential_type)
            response = _xml(gmp.create_task(name=request.name, config_id=config.attrib["id"], target_id=target_id, scanner_id=scanner.attrib["id"]))
        task_id = response.attrib.get("id")
        if not task_id:
            raise RuntimeError("Greenbone did not create scan task")
        result = {"taskId": task_id, "targetId": target_id, "targetCreated": target_created, "targetName": target_name, "configId": config.attrib["id"], "scannerId": scanner.attrib["id"], "portListId": ports.attrib["id"]}
        event("gmp.scan.created", **result, scannerName=_name(scanner), scannerStatus=_text(scanner, "status", "unknown"))
        return result
    except GmpUnavailable as exc:
        event("gmp.scan.creation.failed", name=request.name, error=str(exc), **socket_details())
        raise HTTPException(503, str(exc)) from exc
    except ProfileResolutionError as exc:
        event("gmp.scan.profile.resolution.failed", name=request.name,
              requestedProfile=exc.profile, configuredConfigId=exc.configured_id,
              availableConfigurations=exc.available_configs, error=str(exc))
        raise HTTPException(422, exc.detail()) from exc
    except (ValueError, RuntimeError) as exc:
        event("gmp.scan.creation.failed", name=request.name, error=str(exc), **socket_details())
        raise HTTPException(422, {"code": "greenbone_task_creation_failed", "message": "Greenbone could not create the scan task"}) from exc
    except Exception as exc:
        event("gmp.scan.creation.failed", name=request.name, error=str(exc), **socket_details())
        raise HTTPException(503, str(exc)) from exc


@app.get("/gmp/tasks/{task_id}")
def get_task(task_id: str):
    try:
        status, progress, report_id = task_snapshot(task_id)
        result = {"status": status, "progress": progress, "latest_report_id": report_id}
        event("gmp.task.polled", taskId=task_id, reportAvailable=bool(report_id), **result)
        return result
    except Exception as exc:
        event("gmp.task.poll.failed", taskId=task_id, error=str(exc), **socket_details())
        raise HTTPException(503, str(exc)) from exc


@app.post("/gmp/tasks/{task_id}/start")
def start_task(task_id: str):
    try:
        with session() as gmp:
            gmp.start_task(task_id)
        event("gmp.task.started", taskId=task_id)
        return {"status": "started", "task_id": task_id}
    except Exception as exc:
        event("gmp.task.start.failed", taskId=task_id, error=str(exc), **socket_details())
        raise HTTPException(503, str(exc)) from exc


@app.post("/gmp/tasks/{task_id}/stop")
def stop_task(task_id: str):
    try:
        event("gmp.task.cancellation.requested", taskId=task_id)
        with session() as gmp:
            gmp.stop_task(task_id)
        event("gmp.task.cancellation.requested_by_gvmd", taskId=task_id)
        return {"status": "stop_requested", "task_id": task_id}
    except Exception as exc:
        event("gmp.task.cancellation.failed", taskId=task_id, error=str(exc), **socket_details())
        raise HTTPException(503, str(exc)) from exc


@app.get("/gmp/reports/{report_id}/findings")
def findings(report_id: str):
    try:
        results = normalized_report(report_id)
        event("gmp.report.available", reportId=report_id, findingCount=len(results))
        return {"reportId": report_id, "findings": results}
    except Exception as exc:
        event("gmp.report.failed", reportId=report_id, error=str(exc), **socket_details())
        raise HTTPException(503, str(exc)) from exc
