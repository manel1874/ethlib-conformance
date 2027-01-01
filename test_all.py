"""Verify the archived all-library run and the three separate patched builds."""

import itertools
import json
import unittest

import run

FIXES = {
    "c": "32de3e6c8b77c7cd223b188f9fb75548a4b00d0e",
    "dotnet": "a695b9e0840ece17244608c2a6808cafa6127cb7",
    "zig": "4a48f08432590e53b1e9f08736482fd95c20fb9f",
}


class AllLibraries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        results = run.ROOT / "results"
        cls.original = json.loads((results / "xx-all.json").read_text())
        cls.fixed = json.loads((results / "xx-fixed.json").read_text())
        cls.cases = json.loads(run.AUTH_VECTORS.read_text())["cases"]

    def test_pins_and_controls(self):
        self.assertEqual(len(run.ALL_PEERS), 19)
        self.assertNotIn("swift-legacy", run.ALL_PEERS)
        for name, revision in FIXES.items():
            pin = f"{name}-libp2p"
            self.assertEqual(self.fixed["versions"][pin], revision)
            self.assertNotEqual(self.original["versions"][pin], revision)
        for report, names in ((self.original, run.ALL_PEERS), (self.fixed, FIXES)):
            self.assertEqual(report["versions"]["ethlib"], run.REV)
            self.assertEqual(report["suite"], run.SUITE.decode())
            n = 3 if report is self.original else 1
            self.assertEqual(report["vectors_passed"], n)
            self.assertEqual(report["authenticated_vectors_passed"], 9 * n)
            for name in run.CONTROL_PEERS.intersection(names):
                control = report[f"{name}_control"]
                self.assertEqual(control["status"], "pass")
                hashes = control["initiator"]["handshake_hashes"]
                self.assertEqual(len(hashes), 3)
                self.assertEqual(hashes, control["responder"]["handshake_hashes"])

    def test_all_sessions(self):
        checkpoints = 0
        for report, names in ((self.original, run.ALL_PEERS), (self.fixed, FIXES)):
            self.assertEqual(
                (report["sessions_passed"], report["payload_sessions_passed"]),
                (3397, 306) if report is self.original else (600, 54),
            )
            for key, n in (("sessions", 100), ("payload_sessions", 9)):
                rows = report[key]
                expected = list(itertools.product(range(1, n + 1), names, run.ROLES))
                self.assertEqual(report[key + "_expected"], len(expected))
                self.assertEqual(
                    [(r["iteration"], r["adapter"], r["role"]) for r in rows], expected
                )
                self.assertEqual(
                    report[key + "_passed"], sum(r["status"] == "pass" for r in rows)
                )
                for row in rows:
                    if key == "payload_sessions":
                        case = self.cases[row["iteration"] - 1]
                        self.assertEqual(row["fixture"], case["name"])
                    if row["status"] == "pass":
                        self.check_success(row)
                        checkpoints += len(row["adapter_handshake_hashes"])
                    else:
                        self.assertIs(report, self.original)
                        self.check_rejection(row)
        self.assertEqual(checkpoints, 13071)

    def check_success(self, row):
        self.assertEqual(row["echo_bytes"], [6, 256, 4096])
        self.assertEqual(
            row["ethlib_authenticated"], self.cases[0]["responder"]["peer_id"]
        )
        self.assertEqual(
            row["adapter_authenticated"], self.cases[0]["initiator"]["peer_id"]
        )
        hashes = row["adapter_handshake_hashes"]
        self.assertEqual(len(hashes), 3)
        self.assertEqual(hashes, row["ethlib_and_wire_hashes"])
        self.assertEqual(hashes[-1], row["adapter_handshake_hash"])
        self.assertEqual(hashes[-1], row["ethlib_and_wire_hash"])
        for digest in hashes:
            self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def check_rejection(self, row):
        self.assertIn(row["adapter"], FIXES)
        self.assertEqual(row["status"], "failed")
        self.assertIn("NoiseError.identity", row["error"])
        self.assertNotIn("adapter_handshake_hashes", row)
        diagnostic = row["identity_diagnostic"]
        self.assertTrue(diagnostic["expected_identity_key"])
        self.assertEqual(diagnostic["message"], 3 if row["role"] == "initiator" else 2)
        if row["adapter"] == "c":
            self.assertEqual(diagnostic["signature_bytes"], 64)
            self.assertFalse(diagnostic["canonical_der_scalars"])
            self.assertTrue(diagnostic["compact_as_der_verified"])
        else:
            self.assertTrue(diagnostic["canonical_der_scalars"])
            self.assertTrue(diagnostic["ecdsa_verified"])
            self.assertIs(diagnostic["low_s"], False)
