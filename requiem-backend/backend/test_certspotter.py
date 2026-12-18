import base64
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend.app.services import asset_discovery as discovery


def issuance(identifier="1"):
    return {
        "id": identifier,
        "tbs_sha256": "fingerprint-" + identifier,
        "dns_names": ["example.com", "*.example.com", "api.example.com", "otherexample.com"],
        "issuer": {"name": "CN=Test CA"},
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
    }


def response(payload, status=200):
    return Mock(status_code=status, json=Mock(return_value=payload))


class CertSpotterTests(unittest.TestCase):
    def test_pagination_authentication_and_existing_contract(self):
        first = issuance()
        with patch.dict("os.environ", {"CERTSPOTTER_API_KEY": "test-key"}), patch.object(
            discovery.requests, "get",
            side_effect=[response([first]), response([first, issuance("2")]), response([])],
        ) as get:
            entries = discovery._fetch_crtsh_entries("https://EXAMPLE.COM/path")
        self.assertEqual(len(entries), 2)
        self.assertEqual(get.call_args_list[1].kwargs["params"]["after"], "1")
        self.assertEqual(get.call_args.kwargs["headers"]["Authorization"], "Bearer test-key")
        self.assertEqual(get.call_args.kwargs["params"]["expand"], ["dns_names", "issuer", "cert_der"])
        self.assertEqual(set(discovery._extract_crtsh_subdomains(entries, "example.com")), {"example.com", "api.example.com"})
        certs = discovery.get_crtsh_cert_info("example.com", entries)
        self.assertEqual(len(certs), 2)
        self.assertEqual(certs[0]["issuer"], "CN=Test CA")
        self.assertEqual(certs[0]["not_after"], first["not_after"])
        self.assertIsInstance(certs[0]["days_remaining"], int)
        self.assertIsNone(certs[0]["serial_number"])
        self.assertEqual(certs[0]["key_algorithm"], "unknown")

    def test_real_certificate_metadata(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(123)
            .not_valid_before(now).not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256())
        )
        item = issuance()
        item["cert_der"] = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
        entry = discovery._certspotter_entry(item, "example.com")
        self.assertEqual(entry["serial_number"], "7b")
        self.assertEqual(entry["key_algorithm"], "RSA")
        self.assertEqual(entry["key_size"], 2048)
        self.assertEqual(entry["common_name"], "example.com")

    def test_failures_preserve_successful_pages(self):
        for failure in (response({}, 429), response({}, 401), response({}, 503), response({}), response(None), discovery.requests.Timeout()):
            with self.subTest(failure=failure), patch.object(
                discovery.requests, "get", side_effect=[response([issuance()]), failure],
            ):
                self.assertEqual(len(discovery._fetch_crtsh_entries("example.com")), 1)

    def test_repeated_cursor_and_invalid_records(self):
        with patch.object(discovery.requests, "get", side_effect=[response([issuance()]), response([issuance()])]) as get:
            self.assertEqual(len(discovery._fetch_crtsh_entries("example.com")), 1)
            self.assertEqual(get.call_count, 2)
        self.assertIsNone(discovery._certspotter_entry({"dns_names": [None, 123, "otherexample.com"]}, "example.com"))
        item = issuance()
        item["cert_der"] = "invalid DER"
        self.assertEqual(discovery._certspotter_entry(item, "example.com")["not_after"], item["not_after"])
        with patch.object(discovery.requests, "get") as get:
            self.assertEqual(discovery._fetch_crtsh_entries("invalid domain"), [])
            get.assert_not_called()

    def test_discovery_entry_point_preserves_return_schema(self):
        # Isolate generated scanner files and external executables from the test.
        with tempfile.TemporaryDirectory() as directory, patch.object(
            discovery, "Path", side_effect=lambda value: Path(directory) / value,
        ), patch.object(discovery, "_run_subfinder", return_value=["example.com"]), patch.object(
            discovery.requests, "get", side_effect=[response([issuance()]), response([])],
        ), patch.object(discovery, "_run_httpx", return_value=({"api.example.com"}, True)), patch.object(
            discovery, "_run_dns", return_value={"example.com": "127.0.0.1", "api.example.com": "127.0.0.1"},
        ):
            assets, certs = discovery.discover_assets("example.com", use_crtsh=True)
        self.assertEqual({asset["domain"] for asset in assets}, {"example.com", "api.example.com"})
        self.assertEqual(set(assets[0]), {"domain", "ip", "is_live", "live_httpx"})
        self.assertEqual(set(certs[0]), {
            "common_name", "issuer", "not_before", "not_after", "serial_number",
            "entry_timestamp", "name_value", "is_expired", "days_remaining",
            "signature_algorithm", "key_algorithm", "key_size",
        })

    def test_scan_handler_enriches_assets_and_cbom(self):
        # Import the app against an in-memory database to avoid changing local users.
        from sqlalchemy import create_engine
        from backend.app import db
        with patch.object(db, "engine", create_engine("sqlite://")):
            from backend.app import main

        entries = [discovery._certspotter_entry(issuance(), "example.com")]
        certs = discovery.get_crtsh_cert_info("example.com", entries)
        assets = [{"domain": "api.example.com", "ip": "127.0.0.1", "is_live": True, "live_httpx": True}]
        crypto = [{
            "domain": "api.example.com", "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
            "ports": {"443": True}, "certificate_status": "VALID",
        }]
        with patch.object(main, "discover_assets", return_value=(assets, certs)) as discover, patch.object(
            main, "run_crypto_scans", return_value=crypto,
        ), patch.object(main, "save_scan"), patch.object(main, "build_scan_context"):
            result = main.scan_domain(main.ScanRequest(domain="example.com"))
        self.assertTrue(discover.call_args.kwargs["use_crtsh"])
        for item in (result["assets"][0], result["cbom"][0]):
            self.assertEqual(item["issuer"], "CN=Test CA")
            self.assertEqual(item["cert_valid_to"], "2027-01-01T00:00:00Z")
        self.assertEqual(result["cbom"][0]["tls_version"], "TLSv1.3")
        # Mixed legacy and RFC 3339 timestamps must remain sortable.
        legacy = dict(certs[0], entry_timestamp="2025-01-01 00:00:00")
        self.assertEqual(len(main._build_crtsh_domain_map([legacy, certs[0]])["api.example.com"]), 2)


if __name__ == "__main__":
    unittest.main()
