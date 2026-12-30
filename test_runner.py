"""Regression tests for the comparator and failure reporting."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run


class ComparatorTests(unittest.TestCase):
    def setUp(self):
        self.case = json.loads((run.VENDOR / run.FIXTURE).read_text())["vector"]
        self.wire = [bytes.fromhex(m["ciphertext"]) for m in self.case["messages"]]
        self.digest = bytes.fromhex(self.case["handshake_hash"])

    def test_hash_from_published_wire(self):
        prologue = bytes.fromhex(self.case["init_prologue"])
        self.assertEqual(run.transcript(self.wire[:3], prologue), self.digest)

    def test_comparator_localizes_a_record_difference(self):
        records = self.wire[:3] + [self.digest] * 2 + self.wire[3:]
        records[6] = b"wrong test result"
        with (
            patch.object(run, "records", return_value=records),
            self.assertRaisesRegex(ValueError, "noise-c message 5"),
        ):
            run.vector(run.ORACLE)

    def test_record_order_and_early_stop_in_both_roles(self):
        first, second, third = self.wire[:3]
        for role, sent, received in (
            ("initiator", [second], [first]),
            ("responder", [first], [second]),
        ):
            self.assertEqual(
                run.handshake_records(role, sent, received), [first, second]
            )
        records = run.handshake_records(
            "initiator", [second, b"transport"], [first, third]
        )
        self.assertEqual(records, self.wire[:3])

    def test_swift_profiles_differ_only_in_crypto_dependencies(self):
        pins = run.versions(["swift-legacy", "swift"])
        self.assertEqual(pins["swift-libp2p-crypto (swift-legacy)"], "0.2.7")
        self.assertEqual(pins["swift-libp2p-crypto (swift)"], "0.3.0")
        self.assertEqual(pins["swift-noise"], "0.1.1")
        legacy, current = run.swift_pins("legacy"), run.swift_pins("current")
        changed = {
            name
            for name in legacy.keys() | current.keys()
            if legacy.get(name) != current.get(name)
        }
        self.assertEqual(
            changed, {"swift-libp2p-crypto", "secp256k1.swift", "swift-secp256k1"}
        )

    def test_peer_id_leading_zeroes(self):
        self.assertEqual(run.base58(bytes([0, 0, 1])), "112")


class ReportingTests(unittest.IsolatedAsyncioTestCase):
    async def test_failure_does_not_skip_other_sessions(self):
        with tempfile.TemporaryDirectory() as d:
            report = Path(d) / "result.json"
            with (
                patch.object(
                    run, "vector", side_effect=[{}, ValueError("fixture"), {}]
                ),
                patch.object(run, "records", return_value=[b"one", b"two"]),
                patch.object(run, "session", side_effect=[TimeoutError(), {}, {}, {}]),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(await run.run(1, report), 1)
            result = json.loads(report.read_text())
            self.assertEqual(result["vectors_passed"], 2)
            self.assertEqual(result["sessions_passed"], 3)
            self.assertIn("TimeoutError", result["sessions"][0]["error"])
            self.assertEqual(result["sessions"][3]["status"], "pass")

    async def test_c_control_and_identity_rejection_are_separate(self):
        diagnostic = {
            "message": 3,
            "signature_bytes": 64,
            "expected_identity_key": True,
            "strict_der_decoded": False,
            "compact_as_der_verified": True,
        }
        with tempfile.TemporaryDirectory() as d:
            report = Path(d) / "result.json"
            with (
                patch.object(run, "vector", return_value={}),
                patch.object(run, "records", return_value=[b"one", b"two"]),
                patch.object(run, "control_session", return_value={"status": "pass"}),
                patch.object(
                    run,
                    "session",
                    side_effect=[run.ExchangeFailure("identity", diagnostic), {}],
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(await run.run(1, report, ["c"]), 1)
            result = json.loads(report.read_text())
            self.assertEqual(result["c_control"]["status"], "pass")
            self.assertEqual(result["sessions_expected"], 2)
            self.assertEqual(result["sessions_passed"], 1)
            failure, success = result["sessions"]
            self.assertEqual(failure["status"], "failed")
            self.assertEqual(failure["identity_diagnostic"], diagnostic)
            self.assertNotIn("identity_diagnostic", success)
            self.assertEqual(list(result["vectors"]), ["ethlib"])

    async def test_swift_controls_and_ethlib_results_are_independent(self):
        diagnostic = {
            "message": 2,
            "signature_bytes": 65,
            "expected_identity_key": True,
            "canonical_der_scalars": False,
            "low_s": None,
        }
        cases = [
            run.ExchangeFailure(
                "signatureMalformed", handshake=[bytes(32), bytes(207)]
            ),
            run.ExchangeFailure("identity", diagnostic),
            {},
            {},
        ]
        with tempfile.TemporaryDirectory() as d:
            report = Path(d) / "result.json"
            with (
                patch.object(run, "vector", return_value={}),
                patch.object(run, "records", return_value=[b"one", b"two"]),
                patch.object(run, "control_session", return_value={"status": "pass"}),
                patch.object(run, "session", side_effect=cases),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(await run.run(1, report, ["swift-legacy", "swift"]), 1)
            result = json.loads(report.read_text())
            self.assertEqual(result["swift-legacy_control"]["status"], "pass")
            self.assertEqual(result["swift_control"]["status"], "pass")
            self.assertEqual(result["sessions_passed"], 2)
            self.assertEqual(result["sessions_expected"], 4)
            self.assertEqual(
                result["sessions"][0]["handshake_message_bytes"], [32, 207]
            )
            self.assertEqual(result["sessions"][1]["identity_diagnostic"], diagnostic)
            self.assertEqual(result["sessions"][2]["adapter"], "swift")

    async def test_control_error_fails_run_even_when_sessions_pass(self):
        with tempfile.TemporaryDirectory() as d:
            report = Path(d) / "result.json"
            with (
                patch.object(run, "vector", return_value={}),
                patch.object(run, "records", return_value=[b"one", b"two"]),
                patch.object(
                    run, "control_session", side_effect=RuntimeError("control")
                ),
                patch.object(run, "session", return_value={}),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(await run.run(1, report, ["c"]), 1)
            result = json.loads(report.read_text())
            self.assertEqual(result["c_control"]["status"], "failed")
            self.assertEqual(result["sessions_passed"], 2)
