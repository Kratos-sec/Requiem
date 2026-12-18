from backend.app.services.assessment import summarize_assessments


def calculate_rating(cbom):
    summary = summarize_assessments(cbom)
    return {
        "score": None,
        "rating": summary["tls"],
        "quantum_status": summary["quantum"],
        "classical_security": summary["tls"],
    }
