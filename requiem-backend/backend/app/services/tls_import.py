"""Import previously discovered hosts and collect TLS posture evidence only."""

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urlsplit

from backend.app.services.assessment import reassess_scan
from backend.app.services.cbom_generator import generate_cbom
from backend.app.services.real_crypto_scan import scan_tls

MAX_HOSTS = 2000
MAX_INPUT_CHARS = 4_000_000
DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
logger = logging.getLogger(__name__)


def _hostname(raw):
    if not isinstance(raw, str) or not raw or any(ch.isspace() or ch == "\\" for ch in raw):
        raise ValueError("Enter a DNS hostname or an HTTP/HTTPS URL.")
    url = urlsplit(raw if "://" in raw else "//" + raw)
    if url.scheme not in {"", "http", "https"} or url.username is not None or url.password is not None:
        raise ValueError("Use an HTTP/HTTPS URL without credentials, or a DNS hostname.")
    if url.port not in ({None, 80, 443} if url.scheme == "http" else {None, 443}):
        raise ValueError("This import checks TLS on port 443; non-default ports are unsupported.")
    host = (url.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or labels[-1].isdigit() or not all(DNS_LABEL.fullmatch(label) for label in labels):
        raise ValueError("Enter a valid DNS hostname.")
    return host


def parse_host_list(domain, content):
    target = _hostname(domain.strip())
    if ("://" in domain or any(char in domain for char in "/?#@:")):
        raise ValueError("Enter the scan scope as a domain name, without a URL or port.")
    hosts = {}
    skipped = duplicates = 0
    for number, raw in enumerate(content.lstrip("\ufeff").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if line.startswith("{"):
                row = json.loads(line)
                if row.get("failed") is True:
                    skipped += 1
                    continue
                value = row.get("url") or row.get("input") or row.get("host")
            else:
                # Plain httpx output may append status or title fields.
                value = line.split(maxsplit=1)[0]
            host = _hostname(value)
            if host != target and not host.endswith("." + target):
                raise ValueError("Host is outside the requested domain.")
        except (ValueError, UnicodeError) as exc:
            raise ValueError(f"Line {number}: {exc}") from exc
        if host in hosts:
            duplicates += 1
            continue
        hosts[host] = None
        if len(hosts) > MAX_HOSTS:
            raise ValueError(f"Import at most {MAX_HOSTS:,} unique hosts per run.")
    if not hosts:
        raise ValueError("The list has no eligible hosts.")
    return target, list(hosts), {"duplicates": duplicates, "failed_httpx_rows": skipped}


def _tls_row(host, keep_running):
    try:
        row = scan_tls(host, is_running=keep_running)
    except Exception:
        logger.exception("TLS collection failed for imported host %s", host)
        return {"domain": host, "error": "TLS collection failed."}
    certificates = row.get("tls_evidence", {}).get("certificates") or []
    if certificates:
        leaf = certificates[0]
        row["certificate"] = {
            "source": "Live TLS", "issuer_ca": leaf.get("issuer"),
            "expiry_date": leaf.get("not_after"),
        }
    if row.get("tls_version") not in (None, "Unknown", "Not Supported"):
        row["ports"] = {"443": True}
    return row


def collect_host_list(target, hosts, counts, keep_running, progress):
    collected = {}
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = {executor.submit(_tls_row_if_running, host, keep_running): host for host in hosts}
        for future in as_completed(futures):
            row = future.result()
            if row is not None:
                collected[futures[future]] = row
                progress(len(collected))
    cbom = generate_cbom([collected[host] for host in hosts if host in collected])
    assets = [{"domain": host} for host in hosts]
    return reassess_scan({
        "domain": target,
        "scan_mode": "tls_import",
        "stopped": not keep_running(),
        "import_summary": {**counts, "hosts": len(hosts), "processed": len(collected)},
        "summary": {"total_assets": len(hosts)},
        "counts": {"domains": len(hosts)},
        "assets": assets,
        "cbom": cbom,
    }, datetime.now(timezone.utc).isoformat())


def _tls_row_if_running(host, keep_running):
    if not keep_running():
        return None
    row = _tls_row(host, keep_running)
    evidence = row.get("tls_evidence") or {}
    if not keep_running() and evidence.get("execution_status") == "cancelled":
        return None
    return row
