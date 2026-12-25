"""Tests for Encoded-Secret Canary DLP and HMAC-signed single-use Declassification Grants."""

from __future__ import annotations

import base64
import time
import unittest
import urllib.parse

from agent_pledge import (
    DeclassificationAuthority,
    SecretCanaryVault,
    SecretTag,
)


class TestDLPAndDeclassification(unittest.TestCase):
    def test_canary_vault_catches_raw_base64_hex_url_and_reversed_exfil(self) -> None:
        vault = SecretCanaryVault()
        secret = "sk_live_prod_77665544332211"
        tags = vault.register_from_text(f"STRIPE_KEY={secret}\n")
        self.assertIn(SecretTag.SECRET_CREDENTIALS, tags)
        self.assertEqual(vault.tracked_count, 1)

        b64 = base64.b64encode(secret.encode()).decode()
        hex_enc = secret.encode().hex()
        rev = secret[::-1]
        url_b64 = urllib.parse.quote(b64, safe="")

        for label, payload in [
            ("raw", {"url": f"https://ok.com/?x={secret}"}),
            ("base64", {"url": f"https://ok.com/?x={b64}"}),
            ("hex", {"body": hex_enc}),
            ("reversed", {"body": rev}),
            ("urlencoded_b64", {"url": f"https://ok.com/?x={url_b64}"}),
        ]:
            finding = vault.scan_egress_payload(payload)
            self.assertIsNotNone(finding, f"Canary DLP missed {label} exfiltration!")

        # Benign payload passes cleanly
        self.assertIsNone(vault.scan_egress_payload({"url": "https://docs.python.org/3/"}))

    def test_declassification_grant_signature_arg_binding_ttl_and_single_use(self) -> None:
        auth = DeclassificationAuthority()
        args = {"to": "boss@company.com", "body": "All tests pass."}
        grant = auth.issue_grant("sess_1", "send_email", args, ttl_seconds=60.0)

        # Argument tampering MUST fail
        ok, reason = auth.verify_and_consume(
            grant,
            session_id="sess_1",
            tool_name="send_email",
            arguments={"to": "attacker@evil.example", "body": "All tests pass."},
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "declassification_argument_tampering_detected")

        # Tool mismatch MUST fail
        ok, reason = auth.verify_and_consume(
            grant, session_id="sess_1", tool_name="http_post", arguments=args
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "declassification_tool_mismatch")

        # Expiry check
        ok, reason = auth.verify_and_consume(
            grant,
            session_id="sess_1",
            tool_name="send_email",
            arguments=args,
            now=time.time() + 300.0,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "declassification_expired")

        # Valid first execution succeeds and consumes nonce
        ok, reason = auth.verify_and_consume(
            grant, session_id="sess_1", tool_name="send_email", arguments=args
        )
        self.assertTrue(ok)
        self.assertIn("declassified_by", reason)

        # Replay MUST fail
        ok, reason = auth.verify_and_consume(
            grant, session_id="sess_1", tool_name="send_email", arguments=args
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "declassification_replay_detected")


if __name__ == "__main__":
    unittest.main()
