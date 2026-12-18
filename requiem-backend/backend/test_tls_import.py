from unittest import TestCase
from unittest.mock import Mock, patch

from backend.app.services.tls_import import collect_host_list, parse_host_list


class TlsImportTests(TestCase):
    def test_parses_httpx_text_and_jsonl_preserving_www(self):
        target, hosts, counts = parse_host_list("Example.COM.", '\ufeffhttps://WWW.example.com/login [200]\n{"url":"https://www.example.com"}\n{"url":"https://api.example.com"}\n{"input":"unrelated.test","failed":true}')
        self.assertEqual(target, "example.com")
        self.assertEqual(hosts, ["www.example.com", "api.example.com"])
        self.assertEqual(counts, {"duplicates": 1, "failed_httpx_rows": 1})

    def test_rejects_off_scope_invalid_ports_and_credentials(self):
        for row in ("https://example.com.other.test/", "https://example.com:8443", "https://u:p@example.com", "https://example.com:invalid"):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, r"Line 2:"):
                parse_host_list("example.com", "www.example.com\n" + row)

    def test_accepts_1100_hosts_and_rejects_too_many(self):
        def host_text(n):
            return "\n".join(f"h{i}.example.com" for i in range(n))
        self.assertEqual(len(parse_host_list("example.com", host_text(1100))[1]), 1100)
        with self.assertRaisesRegex(ValueError, "2,000"):
            parse_host_list("example.com", host_text(2001))

    def test_partial_run_preserves_every_host_in_the_score_denominator(self):
        hosts = ["www.example.com", "api.example.com"]
        progress = Mock()
        calls = []
        def scan(host, is_running):
            calls.append(host)
            return {"domain": host, "tls_version": "TLSv1.3", "tls_evidence": {
                "protocols": {"TLSv1.3": {"status": "completed", "supported": True}},
            }}
        with patch("backend.app.services.tls_import.scan_tls", side_effect=scan):
            # Start with cancellation to establish zero-coverage behavior.
            stopped = collect_host_list("example.com", hosts, {}, lambda: False, progress)
            self.assertEqual(calls, [])
            self.assertEqual(stopped["assessment_summary"]["domain_scores"]["tls"]["hosts"]["unassessed"], 2)
            self.assertTrue(stopped["stopped"])
            result = collect_host_list("example.com", hosts, {}, lambda: True, progress)
        self.assertCountEqual(calls, hosts)
        self.assertEqual(result["import_summary"]["processed"], 2)
        self.assertEqual(progress.call_args_list[-1].args, (2,))
        self.assertEqual(result["assessment_summary"]["domain_scores"]["tls"]["status"], "provisional")
        self.assertEqual(result["assessment_summary"]["domain_scores"]["quantum"]["status"], "unscored")
