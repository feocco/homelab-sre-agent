from __future__ import annotations

from unittest import TestCase
from urllib.parse import parse_qs, urlsplit

import boto3
from homelab_sre_agent.diagnostic_url import (
    DIAGNOSTIC_BUCKET,
    DiagnosticFetchError,
    DiagnosticUrlRejected,
    allowed_diagnostic_hosts,
    diagnostic_context,
    fetch_diagnostic_text,
    redact_presigned_urls,
    reject_redirect,
    validate_diagnostic_url,
)
from homelab_sre_agent.diagnostics import S3DiagnosticPublisher

SIGNATURE = "supersecretsignature"
ALLOWED = f"https://{DIAGNOSTIC_BUCKET}.s3.amazonaws.com/diagnostics/a.json?X-Amz-Signature={SIGNATURE}"


class DiagnosticUrlTests(TestCase):
    def test_known_bucket_presign_is_allowlisted_and_other_buckets_are_not(self) -> None:
        client = boto3.client(
            "s3",
            region_name="us-east-1",
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
        )
        known = S3DiagnosticPublisher(
            bucket=DIAGNOSTIC_BUCKET,
            prefix="diagnostics",
            url_ttl_seconds=60,
            region_name="us-east-1",
            s3_client=client,
        )
        other = S3DiagnosticPublisher(
            bucket="other-bucket",
            prefix="diagnostics",
            url_ttl_seconds=60,
            region_name="us-east-1",
            s3_client=client,
        )
        known_url = known.presign("diagnostics/service/issue-1/object.json")
        other_url = other.presign("diagnostics/service/issue-1/object.json")
        self.assertIn(urlsplit(known_url).hostname, allowed_diagnostic_hosts())
        validate_diagnostic_url(known_url)
        with self.assertRaises(DiagnosticUrlRejected) as caught:
            validate_diagnostic_url(other_url)
        self.assertEqual(caught.exception.reason, "diagnostic URL host is not allowlisted")
        self.assertNotIn("other-bucket", str(caught.exception))

    def test_rejects_open_urls_without_echoing_them(self) -> None:
        samples = [
            "http://feocco-homelab-sre-diagnostics-010746654656.s3.amazonaws.com/a",
            f"https://user:pass@{DIAGNOSTIC_BUCKET}.s3.amazonaws.com/a",
            f"https://{DIAGNOSTIC_BUCKET}.s3.amazonaws.com:444/a",
            f"https://{DIAGNOSTIC_BUCKET}.s3.amazonaws.com/a#fragment",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/diagnostics",
            "file:///etc/passwd",
            f"https://{DIAGNOSTIC_BUCKET}.s3.amazonaws.com.evil.example/a?X-Amz-Signature={SIGNATURE}",
            f"https://evil.example/a?X-Amz-Signature={SIGNATURE}",
            "https://s3.amazonaws.com/feocco-homelab-sre-diagnostics-010746654656/a",
            "",
            " https://example.com",
            f"https://{DIAGNOSTIC_BUCKET}.s3.amazonaws.com/a\n",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                with self.assertRaises(DiagnosticUrlRejected) as caught:
                    validate_diagnostic_url(sample)
                self.assertNotIn(SIGNATURE, str(caught.exception))
                self.assertNotIn("169.254.169.254", str(caught.exception))
                self.assertNotIn("evil.example", str(caught.exception))

    def test_allows_virtual_hosted_https_urls(self) -> None:
        regional = f"https://{DIAGNOSTIC_BUCKET}.s3.us-east-1.amazonaws.com/diagnostics/a.json?X-Amz-Algorithm=AWS4"
        validate_diagnostic_url(ALLOWED)
        validate_diagnostic_url(regional)
        validate_diagnostic_url(f"https://{DIAGNOSTIC_BUCKET}.s3.amazonaws.com:443/diagnostics/a.json")

    def test_fetch_does_not_follow_redirects_or_leak_the_url(self) -> None:
        def opener(url: str, timeout: float) -> tuple[int, bytes]:
            self.assertEqual(url, ALLOWED)
            self.assertEqual(timeout, 30.0)
            return 302, b"go away"

        with self.assertRaises(DiagnosticFetchError) as caught:
            fetch_diagnostic_text(ALLOWED, opener=opener)
        self.assertEqual(caught.exception.reason, "redirects are not allowed")
        self.assertNotIn(SIGNATURE, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

        def explode(url: str, timeout: float) -> tuple[int, bytes]:
            raise OSError(f"failed to fetch {url}")

        with self.assertRaises(DiagnosticFetchError) as caught:
            fetch_diagnostic_text(ALLOWED, opener=explode)
        self.assertEqual(caught.exception.reason, "diagnostic fetch failed")
        self.assertNotIn(SIGNATURE, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_fetch_returns_utf8_body_and_caps_size(self) -> None:
        def opener(url: str, timeout: float) -> tuple[int, bytes]:
            return 200, b'{"ok": true}'

        self.assertEqual(fetch_diagnostic_text(ALLOWED, opener=opener), '{"ok": true}')

        def huge(url: str, timeout: float) -> tuple[int, bytes]:
            return 200, b"x" * 50

        with self.assertRaises(DiagnosticFetchError) as caught:
            fetch_diagnostic_text(ALLOWED, opener=huge, max_bytes=10)
        self.assertEqual(caught.exception.reason, "diagnostic response is too large")

    def test_rejected_url_is_not_copied_into_the_investigation_note(self) -> None:
        note = diagnostic_context(f"https://evil.example/object?X-Amz-Signature={SIGNATURE}")
        self.assertIn("not allowlisted", note)
        self.assertNotIn(SIGNATURE, note)
        self.assertNotIn("evil.example", note)

    def test_presigned_urls_are_redacted_without_keeping_the_signature(self) -> None:
        text = redact_presigned_urls(f"see {ALLOWED} and then continue")
        self.assertNotIn(SIGNATURE, text)
        self.assertIn("[redacted-presigned-url]", text)
        self.assertIn("continue", text)
        self.assertIn("https://example.com/docs", redact_presigned_urls("https://example.com/docs"))

        access_key = "AKIATESTKEY0000000001"
        client = boto3.client(
            "s3",
            region_name="us-east-1",
            aws_access_key_id=access_key,
            aws_secret_access_key="testingsecretvalue",
        )
        publisher = S3DiagnosticPublisher(
            bucket=DIAGNOSTIC_BUCKET,
            prefix="diagnostics",
            url_ttl_seconds=60,
            region_name="us-east-1",
            s3_client=client,
        )
        signed = publisher.presign("diagnostics/a.json")
        signature = parse_qs(urlsplit(signed).query)["Signature"][0]
        redacted = redact_presigned_urls(f"issue text {signed}")
        self.assertNotIn(access_key, redacted)
        self.assertNotIn(signature, redacted)
        self.assertIn("[redacted-presigned-url]", redacted)

    def test_redirect_handler_does_not_include_the_target(self) -> None:
        with self.assertRaises(DiagnosticFetchError) as caught:
            reject_redirect("https://evil.example/next")
        self.assertEqual(caught.exception.reason, "redirects are not allowed")
        self.assertNotIn("evil.example", str(caught.exception))
