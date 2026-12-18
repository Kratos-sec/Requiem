"""Local TLS fixtures. Run separately from unit tests because they open loopback sockets."""

import socket
import subprocess
import tempfile
import time
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend.app.services.hybrid_scan import (
    HYBRID_GROUPS,
    _capabilities,
    probe_hybrid,
    resolve_openssl,
)
from backend.app.services.real_crypto_scan import _read_ssl_results, scan_tls
from backend.app.services.assessment import assess_asset
from backend.app.services.tool_execution import run_tool


class SSLyzeOutputTests(unittest.TestCase):
    def test_distinguishes_collection_output_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ssl.json"
            for content, expected in (
                (None, "empty_output"),
                ("not JSON", "invalid_json"),
                ('{"server_scan_results":[]}', "no_server_results"),
            ):
                with self.subTest(expected=expected):
                    if content is not None:
                        path.write_text(content, encoding="utf-8")
                    parsed, issue = _read_ssl_results(path, {"status": "completed"}, "localhost", None)
                    self.assertEqual((parsed, issue), ({}, expected))


class LocalTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = resolve_openssl()
        cls.capabilities = _capabilities(cls.openssl)
        if not cls.capabilities.get("groups"):
            raise unittest.SkipTest(
                "No capable native OpenSSL fixture server is installed"
            )
        cls.directory = tempfile.TemporaryDirectory()
        cls.cert_path = Path(cls.directory.name) / "cert.pem"
        cls.key_path = Path(cls.directory.name) / "key.pem"
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1234)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=2))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
            )
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None), critical=True
            )
            .sign(key, hashes.SHA256())
        )
        cls.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        cls.key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    @contextmanager
    def server(self, *options):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        command = [
            self.openssl,
            "s_server",
            "-accept",
            f"127.0.0.1:{port}",
            "-cert",
            str(self.cert_path),
            "-key",
            str(self.key_path),
            "-www",
            "-quiet",
            *options,
        ]
        server = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(30):
                if server.poll() is not None:
                    self.fail("Local OpenSSL fixture exited")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail("Local TLS fixture did not start")
            yield port
        finally:
            server.kill()
            server.wait(timeout=5)

    def test_constrained_hybrid_handshakes_and_trust(self):
        for group in HYBRID_GROUPS:
            with (
                self.subTest(group=group),
                self.server("-tls1_3", "-groups", group) as port,
            ):
                result = probe_hybrid("localhost", port, ca_file=str(self.cert_path))
                matching = next(
                    p for p in result["probes"] if p["offered_group"] == group
                )
                self.assertEqual(matching["status"], "accepted", result)
                self.assertTrue(matching["certificate_validated"], matching)
                untrusted = probe_hybrid("localhost", port)
                observed = next(
                    p for p in untrusted["probes"] if p["offered_group"] == group
                )
                self.assertTrue(observed["handshake_completed"], observed)
                self.assertFalse(observed["certificate_validated"], observed)

    def test_classical_server_does_not_create_hybrid_claim(self):
        with self.server("-tls1_3", "-groups", "X25519") as port:
            result = probe_hybrid("localhost", port)
        self.assertFalse(
            any(p["status"] == "accepted" for p in result["probes"]), result
        )

    def test_mixed_group_server_constrained_offer(self):
        with self.server("-tls1_3", "-groups", "X25519:X25519MLKEM768") as port:
            result = probe_hybrid("localhost", port, ca_file=str(self.cert_path))
        self.assertTrue(
            any(
                p["selected_group"] == "X25519MLKEM768" and p["handshake_completed"]
                for p in result["probes"]
                if p["status"] == "accepted"
            ),
            result,
        )

    def test_real_sslyze_inventory_and_certificate(self):
        with self.server(
            "-min_protocol", "TLSv1.2", "-groups", "X25519:X25519MLKEM768"
        ) as port:
            asset = scan_tls("localhost", port=port)
        evidence = asset["tls_evidence"]
        self.assertTrue(evidence["protocols"]["TLSv1.3"]["supported"], asset)
        self.assertTrue(evidence["protocols"]["TLSv1.2"]["supported"], asset)
        self.assertTrue(evidence["protocols"]["TLSv1.3"]["ciphers"], asset)
        self.assertEqual(asset["certificate_algo"], "RSA", asset)
        self.assertTrue(evidence["certificates"][0]["hostname_matches"], asset)
        self.assertEqual(
            assess_asset(asset)["quantum"]["category"], "Partial readiness"
        )

    def test_real_legacy_protocol_and_cbc(self):
        with self.server("-tls1", "-cipher", "AES128-SHA:@SECLEVEL=0") as port:
            asset = scan_tls("localhost", port=port)
        self.assertTrue(asset["tls_evidence"]["protocols"]["TLSv1"]["supported"], asset)
        self.assertEqual(assess_asset(asset)["tls"]["category"], "Needs attention")

    def test_cancellation_and_missing_tool(self):
        result = scan_tls("localhost", is_running=lambda: False)
        self.assertEqual(result["tls_evidence"]["execution_status"], "cancelled")
        self.assertEqual(result["tls_evidence"]["hybrid"]["status"], "cancelled")
        self.assertEqual(
            run_tool([str(Path(self.directory.name) / "missing.exe")], 1)["status"],
            "unavailable",
        )


if __name__ == "__main__":
    unittest.main()
