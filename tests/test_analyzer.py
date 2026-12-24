"""Unit tests for PhishGuard URL CLI."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from phishguard import analyze_url
from phishguard.cli import main


class TestAnalyzeUrl(unittest.TestCase):
    def test_clean_official_url_scores_low(self) -> None:
        result = analyze_url("https://github.com/pavitrachaudhary109-spec")
        self.assertEqual(result.risk_level, "LOW")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.findings, [])

    def test_official_brand_domain_not_flagged_as_impersonation(self) -> None:
        result = analyze_url("https://accounts.google.com/signin")
        rules = {f.rule for f in result.findings}
        self.assertNotIn("brand_impersonation", rules)

    def test_lookalike_brand_domain_flagged(self) -> None:
        result = analyze_url("http://paypa1-verify-login.secure-account.top/confirm")
        rules = {f.rule for f in result.findings}
        self.assertIn("brand_impersonation", rules)
        self.assertIn("insecure_scheme", rules)
        self.assertIn("risky_tld", rules)
        self.assertEqual(result.risk_level, "HIGH")

    def test_ip_literal_host_and_port(self) -> None:
        result = analyze_url("http://192.168.1.45:8080/login")
        rules = {f.rule for f in result.findings}
        self.assertIn("ip_literal_host", rules)
        self.assertIn("non_standard_port", rules)
        self.assertGreaterEqual(result.score, 40)

    def test_userinfo_at_symbol(self) -> None:
        result = analyze_url("https://bank.example.com@evil.xyz/verify")
        rules = {f.rule for f in result.findings}
        self.assertIn("userinfo_at_symbol", rules)
        self.assertIn("risky_tld", rules)

    def test_punycode_detection(self) -> None:
        result = analyze_url("https://xn--pple-43d.com/login")
        rules = {f.rule for f in result.findings}
        self.assertIn("punycode_idn", rules)

    def test_url_shortener_detection(self) -> None:
        result = analyze_url("https://bit.ly/3xAbCdE")
        rules = {f.rule for f in result.findings}
        self.assertIn("url_shortener", rules)

    def test_score_capped_at_100(self) -> None:
        hostile = (
            "http://paypal@192.168.1.1:8443/"
            "login/verify/urgent/password/otp/suspended/bank/update/"
            "%252e%252e%20%20%20" + "a" * 90
        )
        result = analyze_url(hostile)
        self.assertEqual(result.score, 100)
        self.assertEqual(result.risk_level, "HIGH")

    def test_empty_and_unsupported_scheme_raise(self) -> None:
        with self.assertRaises(ValueError):
            analyze_url("   ")
        with self.assertRaises(ValueError):
            analyze_url("ftp://example.com/file.zip")

    def test_implicit_scheme_supported(self) -> None:
        result = analyze_url("example.com/docs")
        self.assertEqual(result.hostname, "example.com")
        self.assertEqual(result.risk_level, "LOW")


class TestCli(unittest.TestCase):
    def test_json_output_and_fail_on_exit_code(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([
                "--json",
                "--fail-on",
                "high",
                "http://paypa1-secure-login.verify.top/otp",
            ])
        self.assertEqual(code, 2)
        payload = json.loads(buf.getvalue())
        self.assertEqual(len(payload["results"]), 1)
        self.assertEqual(payload["results"][0]["risk_level"], "HIGH")
        self.assertEqual(payload["errors"], [])

    def test_batch_file_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            url_file = Path(tmp) / "urls.txt"
            url_file.write_text(
                "# comment line\nhttps://github.com\n\nhttps://bit.ly/demo123\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["--json", "--file", str(url_file)])
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(len(payload["results"]), 2)


if __name__ == "__main__":
    unittest.main()
