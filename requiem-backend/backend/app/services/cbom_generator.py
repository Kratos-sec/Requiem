from backend.app.services.assessment import apply_asset_assessment


def _key_strength_from_cipher(cipher):
    upper = str(cipher or "").upper()
    if any(word in upper for word in ("CBC", "3DES", "RC4", "NULL", "EXPORT", "MD5")):
        return "WEAK"
    if any(word in upper for word in ("GCM", "CHACHA20", "CCM")):
        return "STRONG"
    return "UNKNOWN"


def generate_cbom(crypto_results):
    cbom = []
    for item in crypto_results:
        entry = dict(item)
        algorithm = str(
            item.get("certificate_algo") or item.get("algorithm") or "UNKNOWN"
        ).upper()
        entry.update(
            {
                "tls_version": item.get("tls_version") or "Unknown",
                "cipher": item.get("cipher") or "Unknown",
                "algorithm_type": algorithm,
                "key_strength": _key_strength_from_cipher(item.get("cipher")),
                "certificate": item.get("certificate") or {},
                "certificate_status": item.get("certificate_status") or "UNKNOWN",
                "ports": item.get("ports") or {},
                "services": item.get("services") or [],
                "type": item.get("type") or "server",
            }
        )
        cbom.append(apply_asset_assessment(entry))
    return cbom
