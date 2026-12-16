"""Automated tests for the phishing analyzer checks, scoring, and optional lookups."""

import base64
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from phish_analyzer.attachments import analyze_attachments
from phish_analyzer.enrich import enrich_iocs
from phish_analyzer.headers import analyze_headers
from phish_analyzer.parser import parse_eml_bytes
from phish_analyzer.report import format_json, format_markdown, format_terminal
from phish_analyzer.scoring import analyze_email, analyze_file
from phish_analyzer.urls import analyze_urls, defang

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


class TestDefangAndUrls(unittest.TestCase):
    def test_defang(self):
        self.assertEqual(defang("https://evil.example/login"), "hxxps[:]//evil[.]example/login")
        self.assertEqual(defang("http://8.8.8.8/a"), "hxxp[:]//8[.]8[.]8[.]8/a")

    def test_anchor_mismatch_and_lookalike(self):
        raw = (
            b"From: a@example.test\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<a href="https://micros0ft-login.xyz/auth">https://login.microsoft.com</a>'
        )
        email = parse_eml_bytes(raw)
        res = analyze_urls(email)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("URL-001", rule_ids)
        self.assertIn("URL-006", rule_ids)
        self.assertIn("URL-008", rule_ids)

    def test_brand_subdomain_on_evil_domain_is_flagged(self):
        raw = (
            b"From: a@example.test\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Visit https://microsoft.attacker.test/login"
        )
        res = analyze_urls(parse_eml_bytes(raw))
        self.assertIn("URL-008", {f.rule_id for f in res.findings})

    def test_official_brand_domain_not_flagged_as_lookalike(self):
        raw = (
            b"From: a@microsoft.com\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Visit https://login.microsoft.com/common"
        )
        res = analyze_urls(parse_eml_bytes(raw))
        self.assertNotIn("URL-008", {f.rule_id for f in res.findings})

    def test_ip_at_and_punycode(self):
        raw = (
            b"From: a@example.test\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"http://8.8.8.8/x https://apple.com@evil.test/y https://xn--pple-43d.example/z"
        )
        res = analyze_urls(parse_eml_bytes(raw))
        rule_ids = {f.rule_id for f in res.findings}
        self.assertTrue({"URL-002", "URL-003", "URL-004"}.issubset(rule_ids))


class TestHeaders(unittest.TestCase):
    def test_conflicting_auth_headers_flagged(self):
        raw = (
            b"Authentication-Results: mx.company.example; spf=fail; dkim=fail; dmarc=fail\r\n"
            b"Authentication-Results: fake.test; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"From: Test <a@evil.test>\r\n\r\nHello"
        )
        res = analyze_headers(parse_eml_bytes(raw))
        self.assertEqual(res.spf, "fail")
        self.assertIn("HDR-009", {f.rule_id for f in res.findings})

    def test_public_originating_ip_captured(self):
        raw = (
            b"Received: from edge.company.example (edge [10.0.0.5]) by mx.company.example; Thu, 17 Dec 2026 10:00:00 +0530\r\n"
            b"Received: from sender.test (sender.test [93.184.216.34]) by edge.company.example; Thu, 17 Dec 2026 09:59:50 +0530\r\n"
            b"From: Alice <alice@example.org>\r\n\r\nHi"
        )
        res = analyze_headers(parse_eml_bytes(raw))
        self.assertEqual(res.originating_ip, "93.184.216.34")

    def test_christopher_name_does_not_trigger_hr_false_positive(self):
        raw = (
            b"Authentication-Results: mx.company.example; spf=pass; dkim=pass; dmarc=pass\r\n"
            b'From: "Christopher Groups" <chris@gmail.com>\r\n\r\nHello'
        )
        res = analyze_headers(parse_eml_bytes(raw))
        rule_ids = {f.rule_id for f in res.findings}
        self.assertNotIn("HDR-007", rule_ids)
        self.assertNotIn("HDR-008", rule_ids)


class TestAttachments(unittest.TestCase):
    def test_fake_pdf_with_mz_bytes_and_double_extension(self):
        payload = base64.b64encode(b"MZ-test-only-not-executable").decode("ascii")
        raw = (
            b"From: bad@evil.test\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
            b"--B\r\nContent-Type: text/plain\r\n\r\nSee file\r\n"
            b"--B\r\nContent-Type: application/pdf\r\n"
            b'Content-Disposition: attachment; filename="doc.pdf.exe"\r\n'
            b"Content-Transfer-Encoding: base64\r\n\r\n"
            + payload.encode("ascii")
            + b"\r\n--B--\r\n"
        )
        res = analyze_attachments(parse_eml_bytes(raw))
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("ATT-001", rule_ids)
        self.assertIn("ATT-005", rule_ids)

    def test_zip_containing_script_is_flagged_without_extracting(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("invoice.js", "// harmless test text")
        payload = base64.b64encode(buf.getvalue()).decode("ascii")
        raw = (
            b"From: bad@evil.test\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="Z"\r\n\r\n'
            b"--Z\r\nContent-Type: text/plain\r\n\r\nCheck zip\r\n"
            b"--Z\r\nContent-Type: application/zip\r\n"
            b'Content-Disposition: attachment; filename="docs.zip"\r\n'
            b"Content-Transfer-Encoding: base64\r\n\r\n"
            + payload.encode("ascii")
            + b"\r\n--Z--\r\n"
        )
        res = analyze_attachments(parse_eml_bytes(raw))
        self.assertIn("ATT-007", {f.rule_id for f in res.findings})


class TestEnrichmentAndCorpus(unittest.TestCase):
    def test_enrichment_skips_cleanly_without_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            cache_file = Path(tmp) / "cache.json"
            with patch.dict("os.environ", {}, clear=True):
                res = enrich_iocs(
                    ips=["93.184.216.34"],
                    urls=["https://example.com"],
                    sha256_hashes=["0" * 64],
                    cache_path=cache_file,
                    env_path=env_file,
                )
            self.assertTrue(res.enabled)
            self.assertEqual(res.providers_used, [])
            self.assertEqual(len(res.providers_skipped), 3)

    def test_enrichment_handles_mocked_virustotal_hit_and_cache(self):
        mock_body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 40}}}}
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            cache_file = Path(tmp) / "cache.json"
            with patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "fake-key"}, clear=True):
                with patch("phish_analyzer.enrich._http_json", return_value=mock_body) as mock_http:
                    first = enrich_iocs([], [], ["a" * 64], cache_path=cache_file, env_path=env_file)
                    second = enrich_iocs([], [], ["a" * 64], cache_path=cache_file, env_path=env_file)
            self.assertEqual(mock_http.call_count, 1)  # second run came from cache
            self.assertIn("TI-001", {f.rule_id for f in first.findings})
            self.assertTrue(second.lookups[0]["cached"])

    def test_sample_corpus_matches_labels_and_formats_output(self):
        labels = json.loads((SAMPLES_DIR / "labels.json").read_text(encoding="utf-8"))
        for filename, expected in labels.items():
            result = analyze_file(str(SAMPLES_DIR / filename))
            self.assertEqual(result.verdict, expected, msg=f"{filename}: got {result.verdict} ({result.score})")
            self.assertIn(result.verdict, format_terminal(result))
            self.assertIn(result.verdict, format_markdown(result))
            parsed_json = json.loads(format_json([result]))
            self.assertEqual(parsed_json["verdict"], expected)


if __name__ == "__main__":
    unittest.main()
