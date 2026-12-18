import copy
import json
import tempfile
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.app.services.assessment import PROTOCOLS, assess_asset, reassess_scan
from backend.app.services.assessment_score import issue, score_assessment
from backend.app.services.cbom_generator import generate_cbom
from backend.app.services.hybrid_scan import parse_handshake
from backend.app.services.real_crypto_scan import parse_sslyze
from backend.app.services import storage
from backend.app.services.tool_execution import run_tool


def modern_asset():
    return {
        "domain": "example.com",
        "certificate_algo": "RSA",
        "key_size": 2048,
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "tls_evidence": {
            "schema_version": 1,
            "observed_at": "2026-12-13T09:00:00Z",
            "protocols": {
                protocol: {
                    "status": "completed",
                    "supported": protocol == "TLSv1.3",
                    "ciphers": (
                        [
                            {
                                "name": "TLS_AES_256_GCM_SHA384",
                                "key_size": 256,
                                "ephemeral_key": {
                                    "type_name": "ECDH",
                                    "curve_name": "X25519",
                                    "size": 253,
                                },
                            }
                        ]
                        if protocol == "TLSv1.3"
                        else []
                    ),
                }
                for protocol in PROTOCOLS
            },
            "certificates": [
                {
                    "public_key_algorithm": "RSA",
                    "public_key_size": 2048,
                    "hostname_matches": True,
                    "trust_valid": True,
                    "signature_hash": "sha256",
                    "not_before": "2026-01-01T00:00:00Z",
                    "not_after": "2027-01-01T00:00:00Z",
                }
            ],
            "hybrid": {"probes": []},
        },
    }


class AssessmentTests(unittest.TestCase):
    def test_domain_prevalence_and_family_deduplication(self):
        assets = []
        for i in range(10):
            asset = modern_asset()
            asset["domain"] = f"host{i}.example.com"
            asset["ip"] = "192.0.2.4"
            assets.append(asset)
        assets[0]["tls_evidence"]["protocols"]["SSLv3"]["supported"] = True
        duplicate = {**assets[0], "domain": "HOST0.example.com."}
        outside = {**assets[0], "domain": "other.example"}
        scan = {"domain": "Example.COM.", "assets": assets, "cbom": [duplicate, outside]}
        scores = reassess_scan(scan)["assessment_summary"]["domain_scores"]
        self.assertEqual(scores["target"], "example.com")
        tls = scores["tls"]
        self.assertEqual(tls["value"], 917)
        self.assertEqual(tls["rating"], "Good")
        self.assertEqual(tls["hosts"]["total"], 10)
        self.assertEqual(tls["deductions"][0]["affected_hosts"], ["host0.example.com"])
        self.assertEqual(tls["deductions"][0]["assessed"], 10)
        self.assertEqual(scores["quantum"]["value"], 850)
        self.assertNotIn("overall", scores)

        for asset in assets[:8]:
            asset["tls_evidence"]["protocols"]["SSLv3"]["supported"] = True
        tls = reassess_scan(scan)["assessment_summary"]["domain_scores"]["tls"]
        self.assertEqual(tls["value"], 865)
        self.assertEqual(tls["deductions"][0]["affected"], 8)

    def test_domain_scores_keep_unknown_hosts_out_of_prevalence(self):
        asset = modern_asset()
        asset["tls_evidence"]["protocols"]["SSLv3"]["supported"] = True
        unknown = {"domain": "unknown.example.com"}
        scan = {"domain": "example.com", "assets": [asset, unknown], "stopped": True}
        tls = reassess_scan(scan)["assessment_summary"]["domain_scores"]["tls"]
        self.assertEqual(tls["status"], "provisional")
        self.assertEqual(tls["value"], 850)
        self.assertEqual(tls["deductions"][0]["assessed"], 1)
        self.assertEqual(tls["deductions"][0]["unknown"], 1)
        self.assertEqual(tls["hosts"]["unassessed"], 1)

    def test_domain_dimensions_are_independently_scored(self):
        asset = {"domain": "example.com", "tls_evidence": {
            "protocols": {"TLSv1.2": {"status": "completed", "supported": True}},
        }}
        summary = reassess_scan({"domain": "example.com", "assets": [asset]})["assessment_summary"]
        scores = summary["domain_scores"]
        self.assertEqual(scores["tls"]["status"], "provisional")
        self.assertEqual(scores["tls"]["value"], 1000)
        self.assertEqual(scores["quantum"]["status"], "unscored")
        self.assertIsNone(scores["quantum"]["value"])

    def test_deduction_floor_and_unknown_only_scores(self):
        candidates = [issue(str(i), "Critical", "Confirmed finding", str(i)) for i in range(4)]
        self.assertEqual(score_assessment({"completed": 4, "unknown": 1}, candidates)["value"], 0)
        self.assertIsNone(score_assessment({"completed": 0, "unknown": 1}, [])["value"])

    def test_classical_chain_still_requires_authentication_migration(self):
        asset = modern_asset()
        asset["tls_evidence"]["certificates"][0].update(
            public_key_algorithm="ML-DSA",
            chain_signatures=["1.2.840.113549.1.1.11"],
        )
        result = assess_asset(asset)
        self.assertEqual(
            result["quantum"]["components"]["authentication"]["category"],
            "Migration needed",
        )

    def test_running_tool_timeout_and_cancellation(self):
        command = [sys.executable, "-c", "import time; time.sleep(10)"]
        self.assertEqual(run_tool(command, 0.1)["status"], "timed_out")
        deadline = time.monotonic() + 0.15
        self.assertEqual(
            run_tool(command, 5, is_running=lambda: time.monotonic() < deadline)[
                "status"
            ],
            "cancelled",
        )

    def test_modern_rsa_has_distinct_tls_and_quantum_results(self):
        result = assess_asset(modern_asset())
        self.assertEqual(result["tls"]["category"], "Meets baseline")
        self.assertEqual(result["quantum"]["category"], "Migration needed")
        self.assertEqual(
            result["quantum"]["components"]["key_exchange"]["category"],
            "Unknown",
        )
        self.assertEqual(result["tls"]["score"]["value"], 1000)
        self.assertEqual(result["quantum"]["score"]["value"], 850)
        self.assertEqual(result["quantum"]["score"]["status"], "provisional")

    def test_missing_sslv3_affects_coverage_without_deducting(self):
        asset = modern_asset()
        evidence = asset["tls_evidence"]
        evidence["protocols"]["SSLv3"] = {"status": "failed"}
        evidence["protocols"]["TLSv1.3"]["ciphers"][0]["name"] = asset["cipher"] = "TLS_CHACHA20_POLY1305_SHA256"
        result = assess_asset(asset)
        self.assertEqual(result["tls"]["coverage"], {"completed": 11, "total": 14, "unknown": 3})
        self.assertEqual(result["tls"]["score"]["value"], 1000)
        self.assertEqual(result["tls"]["score"]["status"], "provisional")
        self.assertEqual(result["quantum"]["score"]["value"], 850)
        self.assertEqual([d["id"] for d in result["quantum"]["score"]["deductions"]], ["pqc_authentication"])

    def test_matching_hybrid_handshake_is_protocol_evidence_not_inventory(self):
        group = "X25519MLKEM768"
        probe = {"status": "accepted", "offered_group": group, "selected_group": group, "handshake_completed": True}
        evidence = {"endpoint": "example.com:443", "hybrid": {"endpoint": "example.com:443", "probes": [probe]}}
        result = assess_asset({"tls_evidence": evidence})
        self.assertTrue(result["hybrid_tls13_observed"])
        self.assertEqual(result["tls"]["score"]["status"], "provisional")
        self.assertEqual(result["tls"]["coverage"]["completed"], 2)
        self.assertEqual(result["quantum"]["coverage"]["completed"], 1)
        self.assertEqual(result["quantum"]["components"]["authentication"]["category"], "Unknown")
        self.assertEqual(result["quantum"]["components"]["encryption"]["category"], "Unknown")
        evidence["hybrid"]["endpoint"] = "example.com:8443"
        result = assess_asset({"tls_evidence": evidence})
        self.assertFalse(result["hybrid_tls13_observed"])
        self.assertEqual(result["tls"]["score"]["value"], None)
        self.assertEqual(result["quantum"]["coverage"]["completed"], 0)

    def test_shared_weak_dh_and_certificate_checks_only_deduct_once_each(self):
        asset = modern_asset()
        evidence = asset["tls_evidence"]
        evidence["protocols"]["TLSv1.2"].update(supported=True, ciphers=[{
            "name": "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            "ephemeral_key": {"type_name": "DH", "size": 1024},
        }])
        evidence["certificates"][0].update(not_after="2026-12-10T00:00:00Z", trust_valid=False)
        result = assess_asset(asset)
        deductions = result["tls"]["score"]["deductions"]
        self.assertEqual({d["id"] for d in deductions}, {"certificate_identity", "weak_ephemeral_key"})
        self.assertEqual(result["tls"]["score"]["value"], 700)
        self.assertEqual(next(d["checks"] for d in deductions if d["id"] == "weak_ephemeral_key"), ["cipher_inventory", "key_exchange_strength"])

    def test_missing_ephemeral_evidence_does_not_pass_baseline(self):
        asset = modern_asset()
        asset["tls_evidence"]["protocols"]["TLSv1.3"]["ciphers"][0].pop("ephemeral_key")
        result = assess_asset(asset)
        self.assertEqual(result["tls"]["category"], "Unknown")
        self.assertEqual(
            result["quantum"]["components"]["key_exchange"]["category"], "Unknown"
        )

    def test_ec256_is_not_aes256(self):
        asset = modern_asset()
        asset["tls_evidence"]["certificates"][0].update(
            public_key_algorithm="ECC", public_key_size=256
        )
        result = assess_asset(asset)
        self.assertEqual(result["tls"]["category"], "Meets baseline")
        self.assertEqual(
            result["quantum"]["components"]["authentication"]["category"],
            "Migration needed",
        )

    def test_known_weakness_survives_incomplete_coverage(self):
        asset = modern_asset()
        asset["tls_evidence"]["protocols"]["TLSv1"]["supported"] = True
        asset["tls_evidence"]["protocols"]["TLSv1.1"] = {"status": "timed_out"}
        result = assess_asset(asset)
        self.assertEqual(result["tls"]["category"], "Needs attention")
        self.assertGreater(result["tls"]["coverage"]["unknown"], 0)

    def test_aes_cbc_is_not_strong(self):
        asset = modern_asset()
        asset["tls_evidence"]["protocols"]["TLSv1.2"].update(
            supported=True, ciphers=[{"name": "TLS_RSA_WITH_AES_256_CBC_SHA"}]
        )
        self.assertEqual(assess_asset(asset)["tls"]["category"], "Needs attention")
        self.assertEqual(
            generate_cbom([{"cipher": "AES256-CBC-SHA"}])[0]["key_strength"], "WEAK"
        )

    def test_failure_and_absent_data_are_unknown(self):
        for item in (
            {},
            {"tls_version": "Not Supported", "cipher": "None"},
            {"error": "timeout"},
        ):
            with self.subTest(item=item):
                result = assess_asset(item)
                self.assertEqual(result["tls"]["category"], "Unknown")
                self.assertEqual(result["quantum"]["category"], "Unknown")

    def test_hybrid_and_classical_certificate_are_partial(self):
        asset = modern_asset()
        asset["tls_evidence"]["hybrid"]["probes"] = [
            {
                "status": "accepted",
                "offered_group": "X25519MLKEM768",
                "selected_group": "X25519MLKEM768",
                "handshake_completed": True,
            }
        ]
        result = assess_asset(asset)
        self.assertEqual(result["quantum"]["category"], "Partial readiness")
        self.assertEqual(result["tls"]["category"], "Meets baseline")

    def test_certificate_signing_algorithm_cannot_define_leaf_key(self):
        server = {
            "server_scan_results": [
                {
                    "scan_result": {
                        "certificate_info": {
                            "status": "COMPLETED",
                            "result": {
                                "certificate_deployments": [
                                    {
                                        "received_certificate_chain": [
                                            {
                                                "public_key": {
                                                    "algorithm": "EllipticCurvePublicKey",
                                                    "key_size": 256,
                                                },
                                                "signature_algorithm_oid": {
                                                    "name": "sha256WithRSAEncryption"
                                                },
                                            }
                                        ],
                                    }
                                ]
                            },
                        }
                    }
                }
            ]
        }
        evidence = parse_sslyze(server, "example.com", "2026-12-13T00:00:00Z")
        self.assertEqual(evidence["certificates"][0]["public_key_algorithm"], "ECC")

    def test_saved_rescore_is_idempotent_and_preserves_observations(self):
        payload = {
            "score": 50,
            "cbom": [
                {
                    "domain": "example.com",
                    "certificate_algo": "RSA",
                    "key_size": 2048,
                    "tls_version": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "risk_level": "High",
                }
            ],
        }
        original = copy.deepcopy(payload)
        result = reassess_scan(payload, "2026-01-01T00:00:00Z")
        self.assertEqual(payload, original)
        self.assertEqual(result, reassess_scan(result))
        self.assertIsNone(result["score"])
        self.assertEqual(
            result["cbom"][0]["assessments"]["observed_at"], "2026-01-01T00:00:00Z"
        )
        self.assertEqual(result["cbom"][0]["assessments"]["tls"]["category"], "Unknown")
        self.assertEqual(result["cbom"][0]["key_size"], 2048)

    def test_legacy_container_formats_and_null_summary(self):
        for container in (
            {"components": [modern_asset()]},
            {"items": [modern_asset()]},
        ):
            result = reassess_scan({"cbom": container, "summary": None})
            self.assertEqual(len(result["cbom"]), 1)
            self.assertEqual(
                result["assessment_summary"]["counts"]["tls"]["Meets baseline"], 1
            )

    def test_cancelled_partial_scan_includes_unscanned_assets(self):
        result = reassess_scan(
            {
                "cbom": [modern_asset()],
                "assets": [
                    {"domain": "example.com"},
                    {"domain": "unfinished.example.com"},
                ],
            }
        )
        self.assertEqual(len(result["cbom"]), 2)
        self.assertEqual(result["assessment_summary"]["counts"]["tls"]["Unknown"], 1)

    def test_history_loading_uses_same_assessment_without_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scans.json"
            original = json.dumps(
                [
                    {
                        "timestamp": "2026-01-01T00:00:00Z",
                        "domain": "example.com",
                        "payload": {"cbom": [modern_asset()]},
                    }
                ]
            )
            path.write_text(original)
            with patch.object(storage, "DATA_FILE", str(path)):
                record = storage.get_latest_scans()[0]
            self.assertEqual(
                record["payload"]["cbom"][0]["assessments"]["tls"]["category"],
                "Meets baseline",
            )
            self.assertEqual(path.read_text(), original)

    def test_handshake_parser_requires_explicit_group_and_completion(self):
        output = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\nVerification: OK"
        run = {"status": "completed", "stdout": "", "stderr": output}
        self.assertEqual(parse_handshake(run, "X25519MLKEM768")["status"], "accepted")
        self.assertEqual(parse_handshake(run, "SecP256r1MLKEM768")["status"], "failed")
        self.assertNotEqual(
            parse_handshake({**run, "status": "timed_out"}, "X25519MLKEM768")["status"],
            "accepted",
        )
        self.assertEqual(
            parse_handshake(
                {**run, "stderr": "alert handshake failure"}, "X25519MLKEM768"
            )["status"],
            "rejected",
        )


if __name__ == "__main__":
    unittest.main()
