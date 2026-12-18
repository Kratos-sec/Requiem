"""Versioned Requiem scoring policy for confirmed findings."""

from collections import defaultdict
from fractions import Fraction
import ipaddress

SCORE_VERSION = "1.0"
DOMAIN_SCORE_VERSION = "2.0"
MAX_SCORE = 1000
POINTS = {"Critical": 300, "High": 150, "Medium": 60, "Low": 20}

FAMILY_CHECKS = {
    "legacy_protocol_policy": ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "modern_tls"),
    "cipher_policy": ("cipher_inventory",),
    "weak_ephemeral_key": ("key_exchange_strength",),
    "pqc_authentication": ("authentication",),
}
CERTIFICATE_CHECKS = {
    "certificate_key_strength": ("_key",),
    "certificate_identity": ("_hostname_matches", "_trust_valid", "_validity", "_signature"),
}
RATINGS = ((920, "Strong"), (800, "Good"), (650, "Fair"), (500, "Needs attention"), (0, "Critical"))


def issue(family, severity, reason, check):
    return {"id": family, "severity": severity, "reason": reason, "checks": [check]}


def score_assessment(coverage, candidates):
    grouped = {}
    for candidate in candidates:
        key = candidate["id"]
        previous = grouped.get(key)
        if not previous:
            grouped[key] = {**candidate, "checks": list(candidate["checks"])}
            continue
        previous["checks"] = sorted(set(previous["checks"] + candidate["checks"]))
        if POINTS[candidate["severity"]] > POINTS[previous["severity"]]:
            previous.update(severity=candidate["severity"], reason=candidate["reason"])
    deductions = sorted(
        ({**entry, "points": POINTS[entry["severity"]]} for entry in grouped.values()),
        key=lambda entry: (-entry["points"], entry["id"]),
    )
    total = sum(deduction["points"] for deduction in deductions)
    status = (
        "unscored" if coverage["completed"] == 0
        else "provisional" if coverage["unknown"]
        else "complete"
    )
    return {
        "version": SCORE_VERSION,
        "max": MAX_SCORE,
        "value": None if status == "unscored" else max(0, MAX_SCORE - total),
        "status": status,
        "deductions": deductions,
    }


def normalize_host(value):
    return value.strip().lower().rstrip(".") if isinstance(value, str) else ""


def _confirmed_pass(result, family):
    if family in CERTIFICATE_CHECKS:
        checks = [
            finding["status"]
            for finding in result["findings"]
            if finding["id"].startswith("certificate_")
            and finding["id"].endswith(CERTIFICATE_CHECKS[family])
        ]
        return bool(checks) and all(status == "pass" for status in checks)
    checks = FAMILY_CHECKS.get(family)
    statuses = {finding["id"]: finding["status"] for finding in result["findings"]}
    return bool(checks) and all(statuses.get(check) == "pass" for check in checks)


def _domain_score(results, stopped):
    confirmed = defaultdict(dict)
    coverage = {"completed": 0, "total": 0, "unknown": 0}
    complete = partial = unassessed = 0
    for host, result in results.items():
        checks = result["coverage"]
        for field in coverage:
            coverage[field] += checks[field]
        if not checks["completed"]:
            unassessed += 1
        elif checks["unknown"]:
            partial += 1
        else:
            complete += 1
        for finding in result["score"]["deductions"]:
            confirmed[finding["id"]][host] = finding

    deductions = []
    total = Fraction()
    for family, affected in confirmed.items():
        peak = max(affected.values(), key=lambda finding: finding["points"])
        assessed = len(affected) + sum(
            _confirmed_pass(result, family)
            for host, result in results.items() if host not in affected
        )
        points = (peak["points"] + Fraction(sum(finding["points"] for finding in affected.values()), assessed)) / 2
        total += points
        deductions.append({
            "id": family,
            "severity": peak["severity"],
            "reason": peak["reason"],
            "points": round(float(points), 2),
            "affected": len(affected),
            "affected_hosts": sorted(affected),
            "assessed": assessed,
            "unknown": len(results) - assessed,
        })

    incomplete = stopped or partial or unassessed or any(entry["unknown"] for entry in deductions)
    status = "unscored" if not coverage["completed"] else "provisional" if incomplete else "complete"
    rounded_total = int(total + Fraction(1, 2))
    value = None if status == "unscored" else max(0, MAX_SCORE - rounded_total)
    return {
        "value": value,
        "rating": next((label for threshold, label in RATINGS if value is not None and value >= threshold), None),
        "status": status,
        "deductions": sorted(deductions, key=lambda entry: (-entry["points"], entry["id"])),
        "deduction_points": min(MAX_SCORE, rounded_total),
        "checks": coverage,
        "hosts": {
            "total": len(results),
            "assessed": complete + partial,
            "complete": complete,
            "partial": partial,
            "unassessed": unassessed,
        },
    }


def domain_scores(items, target=None, stopped=False):
    target = normalize_host(target)
    try:
        ipaddress.ip_address(target)
        subdomains_allowed = False
    except ValueError:
        subdomains_allowed = bool(target)
    hosts = {}
    for item in items:
        host = normalize_host(item.get("domain"))
        if host and (not target or host == target or subdomains_allowed and host.endswith("." + target)):
            hosts[host] = item["assessments"]
    return {
        "target": target or None,
        "version": DOMAIN_SCORE_VERSION,
        "max": MAX_SCORE,
        **{
            dimension: _domain_score(
                {host: assessment[dimension] for host, assessment in hosts.items()}, stopped
            )
            for dimension in ("tls", "quantum")
        },
    }
