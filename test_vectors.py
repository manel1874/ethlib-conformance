"""Check the signed XX fixtures and checkpoint comparisons without rebuilding peers."""

import contextlib
import io
import itertools
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run


class AuthenticatedVectors(unittest.TestCase):
    def setUp(self):
        self.cases = json.loads(run.AUTH_VECTORS.read_text())["cases"]

    def test_extensions_and_wire_hashes(self):
        values = (None, "", "120c2f79616d75782f312e302e30")
        self.assertCountEqual(
            [
                (c["initiator"]["extensions"], c["responder"]["extensions"])
                for c in self.cases
            ],
            list(itertools.product(values, repeat=2)),
        )
        for case in self.cases:
            with self.subTest(case=case["name"]):
                inputs = run.authenticated_inputs(case)
                for role, index in (("initiator", 2), ("responder", 5)):
                    endpoint = case[role]
                    ext = endpoint["extensions"]
                    marker = "00" if ext is None else "01" + ext
                    self.assertEqual(inputs[index].hex(), marker)
                    payload = bytes.fromhex(endpoint["payload"])
                    # The canonical compressed public key occupies 37 bytes.
                    self.assertEqual(payload[:2], b"\x0a\x25")
                    self.assertEqual(
                        run.base58(b"\x00\x25" + payload[2:39]), endpoint["peer_id"]
                    )
                    self.assertEqual(payload[39], 0x12)
                    tail = payload[41 + payload[40] :]
                    expected = (
                        b""
                        if ext is None
                        else bytes([0x22, len(ext) // 2]) + bytes.fromhex(ext)
                    )
                    self.assertEqual(tail, expected)
                messages = [bytes.fromhex(m["body"]) for m in case["handshake"]]
                self.assertEqual(len(messages[0]), 32)
                self.assertEqual(
                    [h.hex() for h in run.transcript_hashes(messages)],
                    [m["hash"] for m in case["handshake"]],
                )

    def test_comparator_identifies_the_endpoint_and_first_disagreement(self):
        case = self.cases[0]
        out = []
        for message in case["handshake"]:
            digest = bytes.fromhex(message["hash"])
            out.extend((bytes.fromhex(message["body"]), digest, digest))
        for role in ("responder", "initiator"):
            payload = bytes.fromhex(case[role]["payload"])
            out.extend((payload, b"\x00\x25" + payload[2:39]))
        out.extend(bytes.fromhex(c) for c in case["transport_ciphertexts"])
        with patch.object(run, "records", return_value=out):
            run.authenticated_vector(run.ORACLE, case)
        for index, diagnostic in (
            (1, "message 1 writer hash"),
            (5, "message 2 reader hash"),
            (6, "message 3 bytes"),
            (9, "responder identity payload"),
            (12, "initiator peer ID"),
            (15, "transport 3"),
        ):
            changed = out.copy()
            changed[index] = b"changed result"
            with (
                self.subTest(diagnostic=diagnostic),
                patch.object(run, "records", return_value=changed),
                self.assertRaisesRegex(ValueError, diagnostic),
            ):
                run.authenticated_vector(run.ORACLE, case)


class VectorStatus(unittest.IsolatedAsyncioTestCase):
    async def test_vector_failure_makes_run_fail_and_preserves_later_results(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(run, "vector", return_value={}),
            patch.object(
                run,
                "authenticated_vector",
                side_effect=[ValueError("message 2"), *({} for _ in range(8))],
            ),
            patch.object(run, "live_sessions") as live,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            path = Path(folder) / "report.json"
            self.assertEqual(await run.run(1, path, (), vectors_only=True), 1)
            live.assert_not_awaited()
            report = json.loads(path.read_text())
            self.assertEqual(report["authenticated_vectors_passed"], 8)
            self.assertEqual(report["authenticated_vectors_expected"], 9)
            first = next(iter(report["authenticated_vectors"]["ethlib"].values()))
            self.assertEqual(first["status"], "failed")
            self.assertIn("message 2", first["error"])


class RecordedCheckpoints(unittest.TestCase):
    def setUp(self):
        self.report = json.loads((run.ROOT / "results/xx-checkpoints.json").read_text())

    def test_signed_replays(self):
        fixtures = json.loads(run.AUTH_VECTORS.read_text())
        self.assertEqual(self.report["versions"]["ethlib"], fixtures["ethlib"])
        self.assertEqual(self.report["suite"], fixtures["suite"])
        self.assertEqual(self.report["authenticated_vectors_passed"], 27)
        self.assertEqual(self.report["authenticated_vectors_expected"], 27)
        self.assertEqual(self.report["vectors_passed"], 3)
        backends = self.report["authenticated_vectors"]
        self.assertEqual(set(backends), {"ethlib", "flynn/noise", "snow"})
        for backend, rows in backends.items():
            self.assertEqual(self.report["vectors"][backend]["status"], "pass")
            self.assertCountEqual(rows, [c["name"] for c in fixtures["cases"]])
            for case in fixtures["cases"]:
                row = rows[case["name"]]
                self.assertEqual(row["status"], "pass")
                self.assertEqual(
                    row["handshake_hashes"], [m["hash"] for m in case["handshake"]]
                )
                self.assertEqual(
                    row["authenticated"], {r: case[r]["peer_id"] for r in run.ROLES}
                )

    def test_live_checkpoints(self):
        peers = ("go", "rust", "blood")
        self.assertEqual(self.report["versions"], run.versions(peers))
        self.assertEqual(self.report["sessions_expected"], 600)
        self.assertEqual(self.report["sessions_passed"], 600)
        control = self.report["blood_control"]
        self.assertEqual(control["status"], "pass")
        self.assertEqual(
            control["initiator"]["handshake_hashes"],
            control["responder"]["handshake_hashes"],
        )
        sessions = self.report["sessions"]
        self.assertCountEqual(
            [(s["adapter"], s["role"], s["iteration"]) for s in sessions],
            list(itertools.product(peers, run.ROLES, range(1, 101))),
        )
        hashes = set()
        for row in sessions:
            self.assertEqual(row["status"], "pass")
            self.assertEqual(row["echo_bytes"], [6, 256, 4096])
            observed = row["adapter_handshake_hashes"]
            self.assertEqual(len(observed), 3)
            self.assertEqual(observed, row["ethlib_and_wire_hashes"])
            self.assertEqual(observed[-1], row["ethlib_and_wire_hash"])
            self.assertEqual(observed[-1], row["adapter_handshake_hash"])
            for digest in observed:
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                hashes.add(digest)
        self.assertEqual(len(hashes), 1800)
