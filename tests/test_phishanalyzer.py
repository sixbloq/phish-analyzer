import unittest
from pathlib import Path

from phishanalyzer.analyzer import analyze_file, verdict_for
from phishanalyzer.parser import parse_email
from phishanalyzer.urls import analyze_url

FIXTURES = Path(__file__).parent / "fixtures"


class ParseTests(unittest.TestCase):
    def test_phishing_fields(self):
        parsed = parse_email((FIXTURES / "phishing.eml").read_bytes())
        self.assertIn("URGENTE", parsed.subject)
        self.assertIn("paypal-secure-account.tk", parsed.headers["from"][0])
        self.assertTrue(parsed.html_body)
        self.assertEqual(parsed.attachments[0].filename, "factura.pdf.exe")


class PhishingFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = analyze_file(FIXTURES / "phishing.eml")

    def test_verdict_is_high_or_critical(self):
        self.assertIn(self.report.verdict, {"high", "critical"})

    def test_auth_failure_detected(self):
        self.assertTrue(
            any(f.category == "auth" and "DMARC" in f.message for f in self.report.findings)
        )

    def test_anchor_mismatch_detected(self):
        self.assertTrue(
            any("texto del enlace" in f.message.lower() for f in self.report.findings)
        )

    def test_embedded_form_detected(self):
        self.assertTrue(any(f.category == "content" for f in self.report.findings))

    def test_executable_attachment_detected(self):
        self.assertTrue(
            any(
                f.category == "attachments" and "ejecutable" in f.message.lower()
                for f in self.report.findings
            )
        )

    def test_urls_extracted(self):
        self.assertTrue(any("203.0.113.10" in url for url in self.report.urls))

    def test_score_is_positive(self):
        self.assertGreater(self.report.score, 0)


class LegitFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = analyze_file(FIXTURES / "legit.eml")

    def test_verdict_is_low(self):
        self.assertEqual(self.report.verdict, "low")

    def test_no_high_findings(self):
        self.assertFalse(
            [f for f in self.report.findings if f.severity in {"high", "critical"}]
        )


class UrlHeuristicTests(unittest.TestCase):
    def test_ip_address_flagged(self):
        findings = analyze_url("http://203.0.113.10/login")
        self.assertTrue(any(f.severity == "high" for f in findings))

    def test_punycode_flagged(self):
        findings = analyze_url("https://xn--pypal-4ve.com/login")
        self.assertTrue(any("punycode" in f.reason.lower() for f in findings))

    def test_brand_in_subdomain_flagged(self):
        findings = analyze_url("https://paypal.com.evil.example/login")
        self.assertTrue(any("paypal" in f.reason.lower() for f in findings))

    def test_shortener_flagged(self):
        findings = analyze_url("https://bit.ly/abc123")
        self.assertTrue(any("acortador" in f.reason.lower() for f in findings))

    def test_userinfo_flagged(self):
        findings = analyze_url("https://accounts.google.com@evil.example/login")
        self.assertTrue(any("credenciales" in f.reason.lower() for f in findings))

    def test_clean_url_has_no_findings(self):
        self.assertEqual(analyze_url("https://www.python.org/downloads"), [])


class ScoringTests(unittest.TestCase):
    def test_verdict_thresholds(self):
        self.assertEqual(verdict_for(0), "low")
        self.assertEqual(verdict_for(7), "medium")
        self.assertEqual(verdict_for(10), "high")
        self.assertEqual(verdict_for(25), "critical")


if __name__ == "__main__":
    unittest.main()
