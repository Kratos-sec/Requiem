import ipaddress
import json
import logging
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from importlib.util import find_spec
from pathlib import Path
from urllib.parse import urlsplit

from backend.app.services.hybrid_scan import probe_hybrid
from backend.app.services.tool_execution import run_tool

logger = logging.getLogger(__name__)
PROTOCOL_KEYS = {
    "SSLv2": "ssl_2_0_cipher_suites",
    "SSLv3": "ssl_3_0_cipher_suites",
    "TLSv1": "tls_1_0_cipher_suites",
    "TLSv1.1": "tls_1_1_cipher_suites",
    "TLSv1.2": "tls_1_2_cipher_suites",
    "TLSv1.3": "tls_1_3_cipher_suites",
}

COLLECTION_MESSAGES = {
    "unavailable": "SSLyze could not be started.",
    "cancelled": "TLS collection was cancelled.",
    "timed_out": "SSLyze did not finish before the timeout.",
    "failed": "SSLyze exited before producing usable results.",
    "empty_output": "SSLyze produced no JSON output.",
    "invalid_json": "SSLyze produced unreadable JSON.",
    "no_server_results": "SSLyze returned no server results.",
    "connection_failed": "SSLyze could not establish a TLS connection to the endpoint.",
}


def _resolve_sslyze_command():
    if find_spec("sslyze") is not None:
        return [sys.executable, "-m", "sslyze"]
    found = shutil.which("sslyze")
    return [found] if found else [sys.executable, "-m", "sslyze"]


def _extract_hostname(domain):
    return urlsplit(domain if "://" in domain else "//" + domain).hostname or ""


def _public_key_algorithm(value):
    upper = str(value or "").upper()
    if "RSA" in upper:
        return "RSA"
    if "ELLIPTIC" in upper or upper in {"EC", "ECC", "ECDSA"}:
        return "ECC"
    for name in ("ED25519", "ED448", "DSA"):
        if name in upper:
            return name
    return value or None


def _hostname_matches(hostname, alternative_names):
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        name = hostname.rstrip(".").encode("idna").decode("ascii").lower()
        for raw in alternative_names.get("dns_names", []):
            candidate = raw.rstrip(".").lower()
            if candidate == name:
                return True
            if (
                candidate.startswith("*.")
                and len(candidate.split(".")) >= 3
                and len(name.split(".")) == len(candidate.split("."))
                and name.endswith(candidate[1:])
            ):
                return True
        return False
    return str(address) in alternative_names.get("ip_addresses", [])


def _certificate_observations(server, hostname):
    block = (server.get("scan_result") or {}).get("certificate_info") or {}
    if block.get("status") != "COMPLETED":
        return []
    observations = []
    for deployment in (block.get("result") or {}).get("certificate_deployments") or []:
        chain = deployment.get("received_certificate_chain") or []
        if not chain:
            continue
        leaf = chain[0]
        public_key = leaf.get("public_key") or {}
        validation = deployment.get("path_validation_results") or []
        trust = (
            any(r.get("was_validation_successful") is True for r in validation)
            if validation
            else None
        )
        observations.append(
            {
                "public_key_algorithm": _public_key_algorithm(
                    public_key.get("algorithm")
                ),
                "public_key_size": public_key.get("key_size"),
                "curve": public_key.get("ec_curve_name"),
                "signature_algorithm": (leaf.get("signature_algorithm_oid") or {}).get(
                    "dotted_string"
                ),
                "signature_hash": (leaf.get("signature_hash_algorithm") or {}).get(
                    "name"
                ),
                "chain_has_sha1": deployment.get("verified_chain_has_sha1_signature"),
                "chain_signatures": [
                    (c.get("signature_algorithm_oid") or {}).get("dotted_string")
                    for c in chain
                ],
                "not_before": leaf.get("not_valid_before"),
                "not_after": leaf.get("not_valid_after"),
                "issuer": (leaf.get("issuer") or {}).get("rfc4514_string"),
                "hostname_matches": (
                    _hostname_matches(hostname, leaf["subject_alternative_name"])
                    if isinstance(leaf.get("subject_alternative_name"), dict)
                    else None
                ),
                "trust_valid": trust,
                "trust_stores": [
                    {
                        "name": (r.get("trust_store") or {}).get("name"),
                        "valid": r.get("was_validation_successful"),
                        "error": r.get("validation_error"),
                    }
                    for r in validation
                ],
            }
        )
    return observations


def parse_sslyze(data, hostname, observed_at):
    servers = data.get("server_scan_results") or []
    if not servers:
        raise ValueError("SSLyze returned no server results")
    server = servers[0]
    scan = server.get("scan_result") or {}
    connection_failed = server.get("connectivity_status") == "ERROR" or bool(server.get("connectivity_error_trace"))
    protocols = {}
    for protocol, key in PROTOCOL_KEYS.items():
        block = scan.get(key) or {}
        result = block.get("result") or {}
        status = (
            "completed"
            if block.get("status") == "COMPLETED"
            and isinstance(result.get("is_tls_version_supported"), bool)
            else "failed" if block else "unavailable"
        )
        protocols[protocol] = {
            "status": status,
            "supported": (
                result.get("is_tls_version_supported")
                if status == "completed"
                else None
            ),
            "reason": (
                COLLECTION_MESSAGES["connection_failed"]
                if connection_failed
                else f"The {protocol} check did not return a result." if status != "completed" else ""
            ),
            "ciphers": [
                {
                    "name": (item.get("cipher_suite") or {}).get("name")
                    or (item.get("cipher_suite") or {}).get("openssl_name"),
                    "key_size": (item.get("cipher_suite") or {}).get("key_size"),
                    "anonymous": (item.get("cipher_suite") or {}).get("is_anonymous"),
                    "ephemeral_key": {
                        k: v
                        for k, v in (item.get("ephemeral_key") or {}).items()
                        if k in {"type_name", "size", "curve_name"}
                    },
                }
                for item in result.get("accepted_cipher_suites") or []
            ],
        }
    return {
        "schema_version": 1,
        "origin": "live",
        "observed_at": observed_at,
        "tool": {"name": "SSLyze", "version": data.get("sslyze_version")},
        "protocols": protocols,
        "certificates": _certificate_observations(server, hostname),
        "connectivity_status": server.get("connectivity_status"),
        "collection_issue": "connection_failed" if connection_failed else None,
    }


def _read_ssl_results(result_path, run, hostname, observed_at):
    if run["status"] in {"unavailable", "cancelled", "timed_out"}:
        return {}, run["status"]
    if not result_path.is_file() or not result_path.stat().st_size:
        return {}, "failed" if run["status"] == "failed" else "empty_output"
    try:
        data = json.loads(result_path.read_text(encoding="utf-8-sig"))
    except (ValueError, OSError):
        return {}, "invalid_json"
    if not isinstance(data, dict) or not isinstance(data.get("server_scan_results"), list):
        return {}, "invalid_json"
    if not data["server_scan_results"]:
        return {}, "no_server_results"
    try:
        return parse_sslyze(data, hostname, observed_at), None
    except (ValueError, TypeError, AttributeError):
        return {}, "invalid_json"


def scan_tls(domain, port=443, is_running=None):
    hostname = _extract_hostname(domain)
    observed_at = datetime.now(timezone.utc).isoformat()
    evidence = {
        "schema_version": 1,
        "origin": "live",
        "observed_at": observed_at,
        "endpoint": f"{hostname}:{port}",
        "protocols": {},
        "certificates": [],
    }
    output = {
        "domain": domain,
        "tls_version": "Unknown",
        "cipher": "Unknown",
        "certificate_algo": None,
        "key_size": None,
        "tls_evidence": evidence,
    }
    if not hostname or hostname.startswith("-"):
        output["error"] = "Invalid TLS hostname"
        return output
    target = f"[{hostname}]:{port}" if ":" in hostname else f"{hostname}:{port}"
    with tempfile.TemporaryDirectory(prefix="requiem-tls-") as directory:
        result_path = Path(directory) / "results.json"
        command = _resolve_sslyze_command() + [
            "--json_out",
            str(result_path),
            "--sni",
            hostname,
            "--certinfo",
            "--sslv2",
            "--sslv3",
            "--tlsv1",
            "--tlsv1_1",
            "--tlsv1_2",
            "--tlsv1_3",
            "--mozilla_config",
            "disable",
            target,
        ]
        run = run_tool(command, 110, is_running)
        parsed, issue = _read_ssl_results(result_path, run, hostname, observed_at)
    evidence.update(parsed)
    if issue:
        evidence["collection_issue"] = issue
        output["error"] = COLLECTION_MESSAGES[issue]
        evidence["protocols"] = {
            p: {
                "status": run["status"] if run["status"] != "completed" else "failed",
                "supported": None,
                "reason": output["error"],
                "ciphers": [],
            }
            for p in PROTOCOL_KEYS
        }
    evidence["execution_status"] = run["status"]
    evidence["endpoint"] = f"{hostname}:{port}"
    evidence["hybrid"] = probe_hybrid(hostname, port, is_running)
    supported = [
        p
        for p in PROTOCOL_KEYS
        if evidence["protocols"].get(p, {}).get("supported") is True
    ]
    if supported:
        output["tls_version"] = supported[-1]
        candidates = evidence["protocols"][supported[-1]].get("ciphers") or []
        if candidates:
            output["cipher"] = candidates[0]["name"]
            evidence["selected_cipher"] = output["cipher"]
    certificates = evidence.get("certificates") or []
    if certificates:
        cert = certificates[0]
        output.update(
            {
                "certificate_algo": cert.get("public_key_algorithm"),
                "algorithm": cert.get("public_key_algorithm"),
                "key_size": cert.get("public_key_size"),
                "signature": cert.get("signature_hash"),
            }
        )
    logger.info(
        "TLS evidence for %s: %s, %s, collection issue: %s",
        domain, run["status"], output["tls_version"], evidence.get("collection_issue")
    )
    return output
