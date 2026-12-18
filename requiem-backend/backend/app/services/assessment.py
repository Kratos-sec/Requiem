"""Versioned, evidence-based TLS and quantum assessments shared by every caller."""

from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from backend.app.services.hybrid_scan import HYBRID_GROUPS
from backend.app.services.assessment_score import domain_scores, issue, normalize_host, score_assessment

ASSESSMENT_VERSION = "2.1"
TLS_CATEGORIES = ("Meets baseline", "Needs attention", "Unknown")
QUANTUM_CATEGORIES = (
    "Migration needed",
    "Partial readiness",
    "PQC observed",
    "Unknown",
)
PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
TLS_SOURCE = "https://www.rfc-editor.org/rfc/rfc9325.html"
PQC_SOURCE = "https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards"
GROUP_SOURCE = "https://www.rfc-editor.org/rfc/rfc10024.html"
AES_SOURCE = "https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs"


def parse_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (
            parsed.replace(tzinfo=timezone.utc)
            if parsed.tzinfo is None
            else parsed.astimezone(timezone.utc)
        )
    except ValueError:
        return None


def _finding(identifier, status, reason, source=TLS_SOURCE):
    return {"id": identifier, "status": status, "reason": reason, "source": source}


def _result(category, findings, issues):
    counts = Counter(item["status"] for item in findings)
    coverage = {
        "completed": counts["pass"] + counts["fail"],
        "total": len(findings),
        "unknown": counts["unknown"],
    }
    return {
        "category": category,
        "findings": findings,
        "coverage": coverage,
        "score": score_assessment(coverage, issues),
    }


def _public_key_check(algorithm, size):
    algo = str(algorithm or "").upper()
    try:
        bits = int(str(size).lower().replace("-bit", ""))
    except (ValueError, TypeError):
        bits = None
    if "RSA" in algo and bits is not None:
        return bits >= 2048
    if algo in {"ECC", "EC", "ECDSA"} and bits is not None:
        return bits >= 256
    if algo in {"ED25519", "ED448"}:
        return True
    if algo == "DSA":
        return False
    return None


def _legacy_evidence(item, observed_at):
    # Legacy records stored a preferred cipher, not an inventory or negotiation group.
    certificate = item.get("certificate") or {}
    return {
        "schema_version": 1,
        "origin": "legacy",
        "observed_at": observed_at,
        "protocols": {},
        "selected_cipher": item.get("cipher"),
        "highest_protocol": item.get("tls_version"),
        "certificates": [
            {
                "public_key_algorithm": item.get("certificate_algo")
                or item.get("algorithm"),
                "public_key_size": item.get("key_size"),
                "signature_hash": item.get("signature"),
                "not_after": certificate.get("expiry_date"),
                "expiry_days_at_observation": certificate.get("expiry_days"),
            }
        ],
        "hybrid": {
            "status": "unavailable",
            "reason": "No negotiated-group evidence was retained in this scan.",
            "probes": [],
        },
    }


def assess_asset(item, observed_at=None):
    evidence = item.get("tls_evidence")
    if not isinstance(evidence, dict):
        evidence = _legacy_evidence(item, observed_at)
    observed_at = evidence.get("observed_at") or observed_at
    hybrid = evidence.get("hybrid") or {}
    endpoint = evidence.get("endpoint")
    hybrid_endpoint = hybrid.get("endpoint")
    matches = bool(endpoint and hybrid_endpoint and endpoint.lower() == hybrid_endpoint.lower())
    # Old records can establish a group observation without enough identity to
    # attribute it to an independently collected protocol inventory.
    probes = hybrid.get("probes") or []
    if endpoint and hybrid_endpoint and not matches:
        probes = []
    negotiated = {
        probe["selected_group"] for probe in probes
        if probe.get("status") == "accepted"
        and probe.get("handshake_completed") is True
        and probe.get("selected_group") in HYBRID_GROUPS
        and probe.get("selected_group") == probe.get("offered_group")
    }
    hybrid_tls13 = bool(negotiated and matches)
    tls, suites = _assess_tls(evidence, observed_at, hybrid_tls13)
    quantum = _assess_quantum(evidence, suites, hybrid, negotiated, item.get("cipher"))
    return {
        "version": ASSESSMENT_VERSION,
        "observed_at": observed_at,
        "origin": evidence.get("origin", "live"),
        "tls": tls,
        "quantum": quantum,
        "hybrid_tls13_observed": hybrid_tls13,
    }


def _assess_tls(evidence, observed_at, hybrid_tls13=False):
    findings = []
    issues = []
    protocols = evidence.get("protocols") or {}
    suites = []
    missing_protocols = []
    for protocol in PROTOCOLS:
        check = protocols.get(protocol) or {}
        completed = check.get("status") == "completed" and isinstance(
            check.get("supported"), bool
        )
        if not completed:
            missing_protocols.append(protocol)
            if protocol == "TLSv1.3" and hybrid_tls13:
                findings.append(_finding(protocol, "pass", "TLS 1.3 handshake observed by the separate OpenSSL hybrid probe. Cipher inventory for this protocol remains incomplete."))
                continue
            findings.append(
                _finding(
                    protocol,
                    "unknown",
                    check.get("reason")
                    or f"{protocol} support check is {check.get('status', 'unavailable')}.",
                )
            )
            continue
        supported = check["supported"]
        if protocol == "TLSv1.3" and hybrid_tls13 and not supported:
            missing_protocols.append(protocol)
            findings.append(_finding(protocol, "unknown", "SSLyze did not observe TLS 1.3, but the matching OpenSSL hybrid handshake negotiated it. The collectors disagree."))
            continue
        obsolete = protocol in PROTOCOLS[:4]
        status = "fail" if supported and obsolete else "pass"
        if status == "fail":
            severity = "High" if protocol in PROTOCOLS[:2] else "Medium"
            issues.append(issue("legacy_protocol_policy", severity, f"{protocol} accepted by the endpoint.", protocol))
        findings.append(
            _finding(
                protocol,
                status,
                f"{protocol} {'accepted' if supported else 'rejected'} by the tested endpoint.",
            )
        )
        if supported:
            suites.extend(check.get("ciphers") or [])

    modern_supported = hybrid_tls13 or any(
        (protocols.get(p) or {}).get("supported") is True for p in PROTOCOLS[4:]
    )
    modern_complete = not any(protocol in missing_protocols for protocol in PROTOCOLS[4:])
    if modern_complete and not modern_supported:
        issues.append(issue("legacy_protocol_policy", "High", "Modern TLS was rejected in both completed protocol checks.", "modern_tls"))
    findings.append(
        _finding(
            "modern_tls",
            "pass" if modern_supported else "fail" if modern_complete else "unknown",
            (
                "TLS 1.2 or TLS 1.3 support observed."
                if modern_supported
                else "No completed positive TLS 1.2/1.3 observation."
            ),
        )
    )

    weak = []
    unrecognized = []
    for suite in suites:
        name = str(suite.get("name") or "").upper()
        aead = "GCM" in name or "CHACHA20" in name or "CCM" in name
        forward_secret = (
            name.startswith("TLS_AES_")
            or name.startswith("TLS_CHACHA20_")
            or "ECDHE" in name
            or "DHE" in name
        )
        ephemeral = suite.get("ephemeral_key") or {}
        ephemeral_size = ephemeral.get("size")
        weak_exchange = (
            ephemeral.get("type_name") == "DH"
            and isinstance(ephemeral_size, int)
            and ephemeral_size < 2048
        )
        critical_suite = suite.get("anonymous") or "NULL" in name or "_ANON_" in name or "_ADH_" in name or "_AECDH_" in name
        obsolete_cipher = any(word in name for word in ("EXPORT", "RC4", "3DES", "DES-CBC", "_DES_", "MD5"))
        weaker_policy = "CBC" in name or (aead and not forward_secret)
        if critical_suite or weak_exchange or obsolete_cipher or weaker_policy:
            weak.append(name)
            if critical_suite or obsolete_cipher or weaker_policy:
                severity = "Critical" if critical_suite else "High" if obsolete_cipher else "Medium"
                issues.append(issue("cipher_policy", severity, f"Non-baseline cipher suite accepted: {name or 'unnamed suite'}.", "cipher_inventory"))
            if weak_exchange:
                issues.append(issue("weak_ephemeral_key", "High", "Weak ephemeral key observed.", "cipher_inventory"))
        elif not aead:
            unrecognized.append(name)
    cipher_complete = not missing_protocols and all(
        protocols[p].get("ciphers") for p in PROTOCOLS if protocols[p]["supported"]
    )
    missing_reason = (
        " Missing protocol checks: " + ", ".join(missing_protocols) + "."
        if missing_protocols else ""
    )
    cipher_status = (
        "fail"
        if weak
        else "pass" if suites and cipher_complete and not unrecognized else "unknown"
    )
    cipher_reason = (
        "Weak accepted suites: " + ", ".join(sorted(set(weak)))
        if weak
        else (
            "Completed cipher inventory uses authenticated encryption and forward-secret suites."
            if cipher_status == "pass"
            else (
                "No weak suite was identified in the classified suites observed. "
                if suites else ""
            ) + "Cipher inventory is incomplete or contains unclassified suites." + missing_reason
        )
    )
    findings.append(_finding("cipher_inventory", cipher_status, cipher_reason))

    exchange_strengths = []
    for suite in suites:
        ephemeral = suite.get("ephemeral_key") or {}
        size = ephemeral.get("size")
        curve = str(ephemeral.get("curve_name") or "").upper()
        kind = ephemeral.get("type_name")
        if curve in {"X25519", "X448"}:
            exchange_strengths.append(True)
        elif kind == "DH" and isinstance(size, int):
            exchange_strengths.append(size >= 2048)
        elif kind in {"ECDH", "EC"} and isinstance(size, int):
            exchange_strengths.append(size >= 256)
        else:
            exchange_strengths.append(None)
    if False in exchange_strengths:
        exchange_status = "fail"
        issues.append(issue("weak_ephemeral_key", "High", "Weak ephemeral key observed.", "key_exchange_strength"))
    elif exchange_strengths and None not in exchange_strengths and cipher_complete:
        exchange_status = "pass"
    else:
        exchange_status = "unknown"
    findings.append(
        _finding(
            "key_exchange_strength",
            exchange_status,
            (
                "Ephemeral-key strength checked for the observed suites."
                if exchange_status == "pass"
                else (
                    "Weak ephemeral key observed."
                    if exchange_status == "fail"
                    else "Complete ephemeral-key strength evidence is unavailable for the accepted suites." + missing_reason
                )
            ),
        )
    )

    certificates = evidence.get("certificates") or []
    for index, certificate in enumerate(certificates):
        prefix = f"certificate_{index + 1}"
        strength = _public_key_check(
            certificate.get("public_key_algorithm"), certificate.get("public_key_size")
        )
        if strength is False:
            issues.append(issue("certificate_key_strength", "High", "A certificate uses a weak public key.", prefix + "_key"))
        findings.append(
            _finding(
                prefix + "_key",
                "unknown" if strength is None else "pass" if strength else "fail",
                f"Certificate public key: {certificate.get('public_key_algorithm') or 'Unknown'}, {certificate.get('public_key_size') or 'unknown'} bits.",
            )
        )
        for field, label in (
            ("hostname_matches", "Hostname match"),
            ("trust_valid", "Certificate trust validation"),
        ):
            value = certificate.get(field)
            if field == "hostname_matches" and value is False:
                issues.append(issue("certificate_identity", "High", f"{label} failed.", prefix + "_" + field))
            findings.append(
                _finding(
                    prefix + "_" + field,
                    (
                        "pass"
                        if value is True
                        else "fail" if value is False else "unknown"
                    ),
                    f"{label}: {value if isinstance(value, bool) else 'not recorded'}.",
                )
            )
        time = parse_time(observed_at)
        before = parse_time(certificate.get("not_before"))
        after = parse_time(certificate.get("not_after"))
        validity = before <= time <= after if before and after and time else None
        days = certificate.get("expiry_days_at_observation")
        if validity is None and isinstance(days, (int, float)) and days < 0:
            validity = False
        if validity is False:
            issues.append(issue("certificate_identity", "High", "A certificate was outside its validity period at observation.", prefix + "_validity"))
        findings.append(
            _finding(
                prefix + "_validity",
                (
                    "pass"
                    if validity is True
                    else "fail" if validity is False else "unknown"
                ),
                (
                    f"The certificate {'was' if validity else 'was not'} within its validity period at observation."
                    if validity is not None
                    else "Certificate validity evidence or observation time is incomplete."
                ),
            )
        )
        signature = (
            str(certificate.get("signature_hash") or "").lower().replace("-", "")
        )
        signature_oid = str(certificate.get("signature_algorithm") or "")
        weak_signature = (
            signature in {"sha1", "md5", "md2"}
            or certificate.get("chain_has_sha1") is True
        )
        if weak_signature:
            # Trust may fail because of the same signature. Score this as one certificate validation issue.
            issues.append(issue("certificate_identity", "High", "A weak certificate-chain signature was observed.", prefix + "_signature"))
        if certificate.get("trust_valid") is False and not (
            certificate.get("hostname_matches") is False or validity is False or weak_signature or strength is False
        ):
            issues.append(issue("certificate_identity", "High", "Certificate chain validation failed.", prefix + "_trust_valid"))
        known_signature = bool(
            signature and signature not in {"unknown", "none"}
        ) or signature_oid in {"1.3.101.112", "1.3.101.113"}
        findings.append(
            _finding(
                prefix + "_signature",
                "fail" if weak_signature else "pass" if known_signature else "unknown",
                (
                    "Weak certificate-chain signature observed."
                    if weak_signature
                    else f"Certificate signature hash: {signature or 'not recorded'}; signature OID: {signature_oid or 'not recorded'}."
                ),
            )
        )
    if not certificates:
        findings.append(
            _finding(
                "certificate", "unknown", "No live certificate details were recorded."
            )
        )
    tls_category = (
        "Needs attention"
        if any(f["status"] == "fail" for f in findings)
        else (
            "Meets baseline"
            if all(f["status"] == "pass" for f in findings)
            else "Unknown"
        )
    )

    return _result(tls_category, findings, issues), suites


def _assess_quantum(evidence, suites, hybrid, negotiated, recorded_cipher):
    certificates = evidence.get("certificates") or []
    issues = []
    components = {}
    components["key_exchange"] = {
        "category": "PQC observed" if negotiated else "Unknown",
        "reason": (
            "Hybrid groups negotiated: "
            + ", ".join(sorted(negotiated))
            if negotiated
            else hybrid.get("reason")
            or "No completed hybrid group handshake was observed; this does not establish absence of PQC support."
        ),
        "source": GROUP_SOURCE,
    }
    classical_exchanges = [
        s.get("ephemeral_key")
        for s in suites
        if (s.get("ephemeral_key") or {}).get("type_name")
        in {"ECDH", "DH", "EC", "X25519", "X448"}
    ]
    if classical_exchanges and not negotiated:
        components["key_exchange"].update(
            {
                "category": "Unknown",
                "reason": "Classical key exchange was observed in the tested suites. Hybrid support remains unestablished.",
            }
        )
    algorithms = {
        str(c.get("public_key_algorithm") or "").upper() for c in certificates
    }
    classical = algorithms.intersection(
        {"RSA", "ECC", "EC", "ECDSA", "ED25519", "ED448", "DSA"}
    )
    classical_chain_signatures = {
        oid
        for certificate in certificates
        for oid in certificate.get("chain_signatures", [])
        if isinstance(oid, str)
        and (
            oid.startswith(("1.2.840.113549.1.1.", "1.2.840.10045.4."))
            or oid in {"1.3.101.112", "1.3.101.113", "1.2.840.10040.4.3"}
        )
    }
    # A PQC leaf key alone cannot establish that handshake authentication and the chain use PQC.
    components["authentication"] = {
        "category": (
            "Migration needed" if classical or classical_chain_signatures else "Unknown"
        ),
        "reason": (
            "Classical certificate public-key algorithms observed: "
            + ", ".join(sorted(classical))
            if classical
            else "Complete PQC handshake-authentication and chain-signature evidence is unavailable."
        ),
        "source": PQC_SOURCE,
    }
    if classical_chain_signatures:
        components["authentication"]["reason"] += (
            " Classical certificate-chain signature OIDs: "
            + ", ".join(sorted(classical_chain_signatures))
            + "."
        )
    if classical or classical_chain_signatures:
        issues.append(issue("pqc_authentication", "High", "Classical certificate authentication was observed.", "authentication"))
    cipher_names = [str(s.get("name") or "").upper() for s in suites]
    if not cipher_names and evidence.get("selected_cipher"):
        cipher_names = [str(evidence["selected_cipher"]).upper()]
    strong_symmetric = bool(cipher_names) and all(
        any(
            token in name.replace("_", "-")
            for token in ("AES-256", "AES256", "AES-192", "AES192", "CHACHA20")
        )
        for name in cipher_names
    )
    components["encryption"] = {
        "category": "Suitable strength observed" if strong_symmetric else "Unknown",
        "reason": (
            "AES-192/256 or ChaCha20 observed in the retained cipher evidence; this covers symmetric encryption only."
            if strong_symmetric
            else "Recorded cipher evidence does not establish the stronger symmetric-encryption target for this assessment; review the actual cipher inventory."
        ),
        "source": AES_SOURCE,
    }
    if cipher_names and not strong_symmetric:
        selected = evidence.get("selected_cipher") or recorded_cipher
        if selected:
            components["encryption"]["reason"] += f" The recorded cipher was {selected}; the assessment also considers the retained suite inventory."
    authentication = evidence.get("authentication") or {}
    if (
        not classical
        and not classical_chain_signatures
        and authentication.get("status") == "completed"
        and authentication.get("pqc_handshake_signature_verified") is True
        and authentication.get("pqc_chain_verified") is True
    ):
        components["authentication"].update(
            {
                "category": "PQC observed",
                "reason": "Verified PQC handshake signature and certificate chain recorded.",
            }
        )
    component_categories = {component["category"] for component in components.values()}
    if negotiated and "Migration needed" in component_categories:
        quantum_category = "Partial readiness"
    elif "Migration needed" in component_categories:
        quantum_category = "Migration needed"
    elif (
        negotiated
        and components["authentication"]["category"] == "PQC observed"
        and strong_symmetric
    ):
        quantum_category = "PQC observed"
    else:
        quantum_category = "Unknown"
    quantum_findings = [
        _finding(
            name,
            (
                "fail"
                if c["category"] == "Migration needed"
                else "unknown" if c["category"] == "Unknown" else "pass"
            ),
            c["reason"],
            c["source"],
        )
        for name, c in components.items()
    ]
    quantum = _result(quantum_category, quantum_findings, issues)
    quantum["components"] = components
    return quantum


def apply_asset_assessment(item, observed_at=None):
    result = dict(item)
    assessment = assess_asset(item, observed_at)
    result["assessments"] = assessment
    # Compatibility fields remain categorical; no numeric score is manufactured.
    result["risk_level"] = assessment["tls"]["category"]
    result["tls_label"] = assessment["tls"]["category"]
    result["quantum_label"] = assessment["quantum"]["category"]
    result["quantum_vulnerable"] = {
        "Migration needed": True,
        "Partial readiness": True,
        "PQC observed": False,
    }.get(assessment["quantum"]["category"])
    return result


def summarize_assessments(items):
    counts = {
        "tls": dict.fromkeys(TLS_CATEGORIES, 0),
        "quantum": dict.fromkeys(QUANTUM_CATEGORIES, 0),
    }
    coverage = {"completed": 0, "total": 0, "unknown": 0}
    for item in items:
        assessment = item.get("assessments") or assess_asset(item)
        for dimension in counts:
            counts[dimension][assessment[dimension]["category"]] += 1
            for field in coverage:
                coverage[field] += assessment[dimension]["coverage"][field]
    tls = (
        "Needs attention"
        if counts["tls"]["Needs attention"]
        else (
            "Meets baseline"
            if items and counts["tls"]["Meets baseline"] == len(items)
            else "Unknown"
        )
    )
    quantum = (
        "Migration needed"
        if counts["quantum"]["Migration needed"]
        else (
            "Partial readiness"
            if counts["quantum"]["Partial readiness"]
            else (
                "PQC observed"
                if items and counts["quantum"]["PQC observed"] == len(items)
                else "Unknown"
            )
        )
    )
    return {
        "version": ASSESSMENT_VERSION,
        "tls": tls,
        "quantum": quantum,
        "counts": counts,
        "coverage": coverage,
    }


def reassess_scan(payload, observed_at=None):
    """Recompute derived fields without altering stored observations or timestamps."""
    result = deepcopy(payload)
    if not isinstance(result, dict):
        return result
    observed_at = result.get("observed_at") or observed_at
    result["observed_at"] = observed_at
    cbom = result.get("cbom")
    if isinstance(cbom, dict):
        cbom = cbom.get("components") or cbom.get("items") or []
    has_cbom = isinstance(cbom, list) and bool(cbom)
    assets = result.get("assets")
    assets = assets if isinstance(assets, list) else []
    items = cbom if has_cbom else assets
    if has_cbom:
        domains = {normalize_host(item.get("domain")) for item in items if isinstance(item, dict)}
        items = list(items) + [
            item
            for item in assets
            if isinstance(item, dict) and normalize_host(item.get("domain")) not in domains
        ]
    assessed = [
        apply_asset_assessment(item, observed_at)
        for item in items
        if isinstance(item, dict)
    ]
    if has_cbom:
        result["cbom"] = assessed
    else:
        result["assets"] = assessed
    by_domain = {normalize_host(item.get("domain")): item for item in assessed}
    enriched_assets = []
    derived_fields = (
        "assessments",
        "risk_level",
        "tls_label",
        "quantum_label",
        "quantum_vulnerable",
    )
    for item in assets:
        if not isinstance(item, dict):
            continue
        assessment_source = by_domain.get(normalize_host(item.get("domain")))
        if assessment_source:
            derived = {field: assessment_source[field] for field in derived_fields}
            enriched_assets.append({**item, **derived})
        else:
            enriched_assets.append(apply_asset_assessment(item, observed_at))
    if has_cbom or assets:
        result["assets"] = enriched_assets
    summary = summarize_assessments(assessed)
    summary["domain_scores"] = domain_scores(
        assessed, result.get("domain") or result.get("target"), bool(result.get("stopped"))
    )
    result["assessment_summary"] = summary
    result["assessment_version"] = ASSESSMENT_VERSION
    result.update(
        {
            "score": None,
            "risk": summary["tls"],
            "rating": summary["tls"],
            "classical_security": summary["tls"],
            "quantum_status": summary["quantum"],
            "quantum_security": summary["quantum"],
        }
    )
    if not isinstance(result.get("summary"), dict):
        result["summary"] = {}
    result["summary"].update(
        {
            "high_risk_assets": summary["counts"]["tls"]["Needs attention"],
            "quantum_vulnerable": sum(
                i.get("quantum_vulnerable") is True for i in assessed
            ),
            "quantum_safe": summary["counts"]["quantum"]["PQC observed"],
            "tls_unknown": summary["counts"]["tls"]["Unknown"],
            "quantum_unknown": summary["counts"]["quantum"]["Unknown"],
        }
    )
    retained_insights = [
        text
        for text in result.get("insights", [])
        if isinstance(text, str)
        and text.startswith(
            ("CSP missing", "HSTS not", "Clickjacking protection", "Scan stopped")
        )
    ]
    result["insights"] = [
        f"TLS security: {summary['tls']}. {summary['counts']['tls']['Unknown']} assets have incomplete TLS evidence.",
        f"Quantum readiness: {summary['quantum']}. Review component findings and the observation date.",
        *retained_insights,
    ]
    return result
