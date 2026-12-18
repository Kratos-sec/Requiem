"""Explicit TLS 1.3 hybrid group observations using a capable native OpenSSL."""

import os
import re
import shutil
from functools import lru_cache
from pathlib import Path

import certifi

from backend.app.services.tool_execution import run_tool

HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")


def resolve_openssl():
    configured = os.getenv("OPENSSL_PATH")
    if configured:
        return configured
    found = shutil.which("openssl")
    if found:
        return found
    for variable in ("ProgramFiles", "ProgramFiles(x86)"):
        directory = os.environ.get(variable)
        if directory:
            for relative in (
                "Git/mingw64/bin/openssl.exe",
                "OpenSSL-Win64/bin/openssl.exe",
            ):
                candidate = Path(directory) / relative
                if candidate.is_file():
                    return str(candidate)
    return "openssl"


@lru_cache(maxsize=4)
def _capabilities(executable):
    version = run_tool([executable, "version"], 3)
    if version["status"] != "completed":
        return {
            "status": "unavailable",
            "reason": "OpenSSL could not start.",
            "executable": executable,
            "groups": [],
        }
    groups = run_tool([executable, "list", "-tls-groups"], 3)
    available = [
        name
        for name in HYBRID_GROUPS
        if re.search(r"\b" + re.escape(name) + r"\b", groups["stdout"])
    ]
    return {
        "status": "completed" if available else "unavailable",
        "reason": (
            "Supported local groups enumerated."
            if available
            else "This OpenSSL build does not expose the required hybrid groups."
        ),
        "executable": executable,
        "version": version["stdout"].strip(),
        "groups": available,
    }


def parse_handshake(result, group):
    output = result["stdout"] + "\n" + result["stderr"]
    selected = re.search(
        r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key)\s*:\s*([^,\s]+)",
        output,
        re.I,
    )
    selected_group = selected.group(1) if selected else None
    protocol = re.search(r"(?:Protocol version\s*:\s*|New,\s*)(TLSv1\.3)", output)
    established = "CONNECTION ESTABLISHED" in output or bool(
        re.search(r"New,\s*TLSv1\.3,\s*Cipher is (?!\(NONE\)|0000)\S+", output)
    )
    complete = bool(protocol and established and selected_group == group)
    cipher = re.search(r"(?:Ciphersuite\s*:\s*|Cipher is\s+)(TLS_[A-Za-z0-9_]+)", output)
    verified = bool(
        re.search(r"Verification:\s*OK|Verify return code:\s*0\s*\(ok\)", output)
    )
    validation_error = re.search(
        r"(?:Verification error|verify error[^:]*):\s*([^\r\n]+)", output
    )
    rejected = bool(
        re.search(
            r"alert (?:handshake failure|illegal parameter|insufficient security)|no suitable key share|no shared groups",
            output,
            re.I,
        )
    )
    status = (
        "accepted"
        if complete and result["status"] == "completed"
        else (
            "rejected"
            if rejected
            else result["status"] if result["status"] != "completed" else "failed"
        )
    )
    return {
        "offered_group": group,
        "selected_group": selected_group,
        "status": status,
        "handshake_completed": complete and result["status"] == "completed",
        "certificate_validated": verified if complete else None,
        "protocol": "TLSv1.3" if status == "accepted" else None,
        "negotiated_cipher": cipher.group(1) if cipher and status == "accepted" else None,
        "validation_error": validation_error.group(1) if validation_error else None,
        "reason": (
            "Constrained hybrid handshake completed."
            if status == "accepted"
            else (
                "Tested group rejected in this probe."
                if status == "rejected"
                else f"Hybrid probe {status}; support remains unknown."
            )
        ),
    }


def probe_hybrid(hostname, port=443, is_running=None, ca_file=None):
    if is_running and not is_running():
        return {"status": "cancelled", "reason": "Scan cancelled.", "probes": []}
    capabilities = _capabilities(resolve_openssl())
    result = {
        **capabilities,
        "endpoint": f"{hostname}:{port}",
        "sni": hostname,
        "probes": [],
    }
    if capabilities["status"] != "completed":
        return result
    for group in HYBRID_GROUPS:
        if is_running and not is_running():
            result["status"] = "cancelled"
            break
        if group not in capabilities["groups"]:
            result["probes"].append(
                {
                    "offered_group": group,
                    "status": "unavailable",
                    "reason": "Group unsupported by the local OpenSSL build.",
                }
            )
            continue
        endpoint = f"[{hostname}]:{port}" if ":" in hostname else f"{hostname}:{port}"
        command = [
            capabilities["executable"],
            "s_client",
            "-connect",
            endpoint,
            "-servername",
            hostname,
            "-tls1_3",
            "-groups",
            group,
            "-brief",
            "-verify_hostname",
            hostname,
            "-CAfile",
            ca_file or certifi.where(),
        ]
        run = run_tool(command, 6, is_running)
        result["probes"].append(parse_handshake(run, group))
    result["reason"] = (
        "Results apply to the explicitly offered groups and the tested endpoint."
    )
    return result
