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


class LiveHashTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        # The fixture has a prologue. Live sessions mix an empty prologue.
        v = json.loads((run.VENDOR / run.FIXTURE).read_text())["vector"]
        self.frames = [bytes.fromhex(m["ciphertext"]) for m in v["messages"][:3]]
        self.digest = run.transcript(self.frames)
        self.hashes = run.transcript_hashes(self.frames)
        self.ids = ["one", run.base58(b"two")]
        self.peer = {"local_peer": self.ids[1], "remote_peer": self.ids[0]}
        self.ethlib = {
            "authentication": dict.fromkeys(run.COMPLETION_CHECKS, True),
            "remote_peer": list(b"two"),
            "handshake_hash": list(self.digest),
            "handshake_hashes": [list(h) for h in self.hashes],
            "signature_bytes": 70,
            "extension_bytes": None,
        }

    async def test_completion_checks_are_required_and_boolean(self):
        first, second, third = self.frames
        reply = self.ethlib, self.peer, [second], [first, third]
        for field in run.COMPLETION_CHECKS:
            for value in (False, None, 1):
                observation = dict.fromkeys(run.COMPLETION_CHECKS, True)
                if value is None:
                    del observation[field]
                else:
                    observation[field] = value
                self.ethlib["authentication"] = observation
                with (
                    patch.object(run, "pair", return_value=reply),
                    self.assertRaisesRegex(ValueError, field),
                ):
                    await run.session("go", "initiator", self.ids)

    async def test_native_hash_required_even_when_ethlib_matches_wire(self):
        first, second, third = self.frames
        reply = self.ethlib, self.peer, [second], [first, third]
        with patch.object(run, "pair", return_value=reply):
            for name in run.PEERS:
                self.peer["handshake_hashes"] = [h.hex() for h in self.hashes]
                for digest in (None, "00" * 32):
                    self.peer["handshake_hash"] = digest
                    with (
                        self.subTest(name=name, digest=digest),
                        self.assertRaisesRegex(
                            ValueError, f"{name} vs EthLib and wire hash"
                        ),
                    ):
                        await run.session(name, "initiator", self.ids)

    async def test_signed_payload_uses_identity_one_and_preserves_wire_order(self):
        first, second, third = self.frames
        self.peer.update(
            handshake_hash=self.digest.hex(),
            handshake_hashes=[h.hex() for h in self.hashes],
        )
        case = json.loads(run.AUTH_VECTORS.read_text())["cases"][-1]
        fixture = case["initiator"]
        self.ids[0] = self.peer["remote_peer"] = fixture["peer_id"]
        setup = run.framed([bytes.fromhex(fixture[k]) for k in ("static", "payload")])
        for role, other, sent, received in (
            ("initiator", "responder", [second], [first, third]),
            ("responder", "initiator", [first, third], [second]),
        ):
            reply = self.ethlib, self.peer, sent, received
            with patch.object(run, "pair", return_value=reply) as exchange:
                row = await run.session("jvm", role, self.ids, case)
            exchange.assert_awaited_once_with(
                [run.ORACLE, other, "--fixture-payload"],
                [run.PEERS["jvm"], role, self.ids[0]],
                "EthLib",
                "jvm",
                setup,
            )
            self.assertEqual(
                row["adapter_handshake_hashes"], [h.hex() for h in self.hashes]
            )
            self.assertEqual(row["ethlib_and_wire_hash"], self.digest.hex())

    async def test_missing_and_divergent_checkpoints_fail_with_matching_final(self):
        first, second, third = self.frames
        reply = self.ethlib, self.peer, [second], [first, third]
        self.peer["handshake_hash"] = self.digest.hex()
        with patch.object(run, "pair", return_value=reply):
            for name in run.PEERS:
                for hashes, problem in (
                    (None, "missing handshake checkpoints"),
                    ([], "checkpoint count"),
                    ([self.hashes[0].hex(), "00" * 32, self.digest.hex()], "message 2"),
                ):
                    self.peer["handshake_hashes"] = hashes
                    with (
                        self.subTest(peer=name, issue=problem),
                        self.assertRaisesRegex((TypeError, ValueError), problem),
                    ):
                        await run.session(name, "initiator", self.ids)
            self.peer["handshake_hashes"] = [h.hex() for h in self.hashes]
            self.ethlib["handshake_hashes"][0] = [0] * 32
            with self.assertRaisesRegex(ValueError, "message 1 EthLib"):
                await run.session("jvm", "initiator", self.ids)

    async def test_control_checks_both_peers_against_wire(self):
        first, second, third = self.frames
        client = {"local_peer": self.ids[0], "remote_peer": self.ids[1]}
        reply = client, self.peer, [first, third], [second]
        client["handshake_hashes"] = self.peer["handshake_hashes"] = [
            h.hex() for h in self.hashes
        ]
        client["handshake_hash"] = self.peer["handshake_hash"] = "00" * 32
        with patch.object(run, "pair", return_value=reply):
            with self.assertRaisesRegex(ValueError, "control initiator"):
                await run.control_session("cpp", self.ids)
            client["handshake_hash"] = self.digest.hex()
            with self.assertRaisesRegex(ValueError, "control responder"):
                await run.control_session("cpp", self.ids)


class TranscriptReportTests(unittest.TestCase):
    def test_recorded_sessions(self):
        self.check_report(
            "transcripts.json", ("cpp", "elixir", "needlefish", "leanp2p")
        )

    def test_kotlin_asm_sidewinder_rs(self):
        self.check_report(
            "kotlin-asm-sidewinder-rs.json",
            ("kotlin", "asm-libp2p", "sidewinder", "libp2p-rs"),
        )

    def test_blood(self):
        self.check_report("blood.json", ("blood",))

    def check_report(self, filename, peers):
        expected = 100 * len(run.ROLES) * len(peers)
        report = json.loads((run.ROOT / "results" / filename).read_text())
        self.assertEqual(report["versions"], run.versions(peers))
        self.assertEqual(report["suite"], run.SUITE.decode())
        self.assertEqual(report["vectors"]["ethlib"]["status"], "pass")
        self.assertEqual(report["sessions_passed"], expected)
        self.assertEqual(report["sessions_expected"], expected)
        self.assertCountEqual(
            [(r["adapter"], r["role"], r["iteration"]) for r in report["sessions"]],
            [(p, role, i) for p in peers for role in run.ROLES for i in range(1, 101)],
        )
        for name in peers:
            self.assertIn(name, run.PEERS)
            control = report[f"{name}_control"]
            self.assertEqual(control["status"], "pass")
            self.assertRegex(control["initiator"]["handshake_hash"], r"^[0-9a-f]{64}$")
            self.assertEqual(
                control["initiator"]["handshake_hash"],
                control["responder"]["handshake_hash"],
            )
        hashes = set()
        for row in report["sessions"]:
            self.assertEqual(row["status"], "pass")
            self.assertEqual(row["echo_bytes"], [6, 256, 4096])
            digest = row["adapter_handshake_hash"]
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            self.assertEqual(digest, row["ethlib_and_wire_hash"])
            hashes.add(digest)
        self.assertEqual(len(hashes), expected)


class ReportingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(run, "check_authenticated", return_value={}))

    async def test_signed_payload_failure_preserves_fresh_results_and_case_order(self):
        with tempfile.TemporaryDirectory() as d:
            report = Path(d) / "result.json"
            cases = json.loads(run.AUTH_VECTORS.read_text())["cases"]
            with (
                patch.object(run, "vector", return_value={}),
                patch.object(run, "records", return_value=[b"one", b"two"]),
                patch.object(
                    run,
                    "session",
                    side_effect=[
                        {},
                        {},
                        ValueError("fixture"),
                        *({} for _ in range(17)),
                    ],
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    await run.run(1, report, ["go"], jobs=3, fixture_payloads=True), 1
                )
            result = json.loads(report.read_text())
            self.assertEqual(result["sessions_passed"], 2)
            self.assertEqual(result["payload_sessions_passed"], 17)
            self.assertEqual(result["payload_sessions_expected"], 18)
            rows = result["payload_sessions"]
            self.assertEqual(rows[0]["status"], "failed")
            self.assertEqual(
                [(r["fixture"], r["role"]) for r in rows],
                [(case["name"], role) for case in cases for role in run.ROLES],
            )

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
