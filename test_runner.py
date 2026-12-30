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
                patch.object(run, "c_control", return_value={"status": "pass"}),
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

    async def test_control_error_fails_run_even_when_sessions_pass(self):
        with tempfile.TemporaryDirectory() as d:
            report = Path(d) / "result.json"
            with (
                patch.object(run, "vector", return_value={}),
                patch.object(run, "records", return_value=[b"one", b"two"]),
                patch.object(run, "c_control", side_effect=RuntimeError("control")),
                patch.object(run, "session", return_value={}),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(await run.run(1, report, ["c"]), 1)
            result = json.loads(report.read_text())
            self.assertEqual(result["c_control"]["status"], "failed")
            self.assertEqual(result["sessions_passed"], 2)
