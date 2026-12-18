from backend.app.services.assessment import apply_asset_assessment, summarize_assessments


def calculate_pqc_risk(key_len, tls_version, cipher_suite):
    # The legacy signature has no public-key algorithm or group evidence.
    return "Unknown"


def assess_pqc_risk(cbom):
    assessed = [apply_asset_assessment(item) for item in cbom]
    return assessed, summarize_assessments(assessed)["tls"]
