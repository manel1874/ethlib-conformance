"""Regression tests for live Noise framing and the recorded transport comparisons."""

import itertools
import json
import unittest
from collections import Counter

import run
import transport

SIGNING_FIXES = {
    "c": "32de3e6c8b77c7cd223b188f9fb75548a4b00d0e",
    "dotnet": "a695b9e0840ece17244608c2a6808cafa6127cb7",
    "zig": "4a48f08432590e53b1e9f08736482fd95c20fb9f",
}


class Comparator(unittest.TestCase):
    def test_wire_lengths_and_xx_order(self):
        for role, left, right in (
            ("initiator", [80], [32, 48]),
            ("responder", [32, 48], [80]),
        ):
            logs = []
            for prefix in (left, right):
                log = run.FrameLog()
                for size in prefix + [65535, 17, 18]:
                    log.record(bytes(size))
                self.assertEqual(len(log), 2)
                logs.append(log.lengths)
            lengths = transport.transport_lengths(role, *logs)
            self.assertEqual(lengths["sent"], [65535, 17, 18])
            self.assertEqual(lengths["received"], lengths["sent"])

    def test_sender_and_receiver_may_split_differently(self):
        trace = {
            "sent": [65535, 65535, 17],
            "send_nonces": [1, 3],
            "received": [64527, 1024, 64527, 1025],
            "receive_nonces": [2, 4],
        }
        transport.check_trace([65519, 65520], trace, 65519)

    def test_rejects_lost_bytes_and_extra_frames(self):
        for lengths in ([270], [272], [271, 16]):
            with self.subTest(lengths=lengths), self.assertRaises(ValueError):
                transport.check_lengths([255], lengths, [1])

    def test_bounds_apply_to_each_record(self):
        for lengths in ([15, 18], [65536]):
            with (
                self.subTest(lengths=lengths),
                self.assertRaisesRegex(ValueError, "body lengths"),
            ):
                transport.check_lengths(
                    [sum(lengths) - 16 * len(lengths)], lengths, [len(lengths)]
                )

    def test_nonce_checkpoints_must_cover_each_round(self):
        for nonces in ([], [1], [1, 1], [2, 2], [1, 3], [True, 2], [1, 2, 3]):
            with self.subTest(nonces=nonces), self.assertRaises(ValueError):
                transport.check_lengths([1, 1], [17, 17], nonces)

    def test_reference_must_send_the_requested_record_size(self):
        with self.assertRaisesRegex(ValueError, "EthLib frames"):
            transport.check_lengths([32752], [32767, 17], [2], 65519)
        transport.check_lengths([32752], [32767, 17], [2], 32751)

    def test_authentication_and_transport_failures_are_distinct(self):
        lengths = ([100, 32768], [32, 150])
        err = run.ExchangeFailure("closed", frame_lengths=lengths)
        row = transport.failure("initiator", err)
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["partial_trace"], {"sent": [32768], "received": []})
        err = run.ExchangeFailure("identity", diagnostic={"message": 2})
        row = transport.failure("responder", err)
        self.assertEqual(row["status"], "identity_rejected")
        self.assertNotIn("partial_trace", row)
        self.assertEqual(
            transport.failure("initiator", TimeoutError())["status"], "failed"
        )


class RecordedTransport(unittest.TestCase):
    def read(self, name):
        return json.loads(
            (run.ROOT / "results" / "transport" / f"{name}.json").read_text()
        )

    def test_full_runs(self):
        for name, peers, limit in (
            ("original", run.ALL_PEERS, 65519),
            ("fixed", tuple(SIGNING_FIXES), 65519),
            ("kotlin-original", ("kotlin",), 65519),
            ("kotlin-fixed", ("kotlin",), 65519),
            ("kotlin-split", ("kotlin",), 32751),
        ):
            report = self.read(name)
            self.assertEqual(report["sizes"], list(transport.SIZES))
            self.assertEqual(report["peers"], list(peers))
            self.assertEqual(
                report["adapter_splits_writes"],
                sorted(transport.RECORD_APIS.intersection(peers)),
            )
            self.assertEqual(report["ethlib_plaintext_limit"], limit)
            self.assertEqual(report["suite"], run.SUITE.decode())
            self.assertEqual(report["versions"]["ethlib"], run.REV)
            self.assertEqual(report["reference_frame_checks"], "pass")
            self.assertEqual(report["repeat_per_role"], 100)
            if name == "fixed":
                for peer, pin in SIGNING_FIXES.items():
                    self.assertEqual(report["versions"][peer + "-libp2p"], pin)
            rows = report["sessions"]
            self.assertEqual(report["counts"], Counter(r["status"] for r in rows))
            self.assertEqual(
                [(r["iteration"], r["adapter"], r["role"]) for r in rows],
                list(itertools.product(range(1, 101), peers, run.ROLES)),
            )
            for trace in report["traces"]:
                transport.check_trace(report["sizes"], trace, limit)
            for row in rows:
                if (
                    name in ("original", "kotlin-original")
                    and row["adapter"] == "kotlin"
                ):
                    self.assertEqual(row["status"], "failed")
                    partial = row["partial_trace"]
                    self.assertEqual(
                        partial["sent"], [n + 16 for n in transport.SIZES[:8]]
                    )
                    self.assertEqual(
                        sum(n - 16 for n in partial["received"]),
                        sum(transport.SIZES[:7]),
                    )
                elif row["status"] == "identity_rejected":
                    self.assertEqual(name, "original")
                    self.assertIn(row["adapter"], SIGNING_FIXES)
                    self.assertTrue(row["identity"]["expected_identity_key"])
                    if row["adapter"] == "c":
                        self.assertTrue(row["identity"]["compact_as_der_verified"])
                    else:
                        self.assertTrue(row["identity"]["ecdsa_verified"])
                        self.assertIs(row["identity"]["low_s"], False)
                else:
                    self.assertEqual(row["status"], "pass")
                    self.assertIn(row["trace"], range(len(report["traces"])))
                    self.assertEqual(len(row["hashes"]), 3)
                    for digest in row["hashes"]:
                        self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_kotlin_before_after(self):
        before = self.read("kotlin-original")
        after = self.read("kotlin-fixed")
        self.assertEqual(
            before["versions"]["kotlin-libp2p"],
            "137c7ca5e42bd8a0332a7d1de5980cf55c332d05",
        )
        self.assertEqual(
            after["versions"],
            before["versions"]
            | {"kotlin-libp2p": "7be3b2cc4da1b132257a69d1e4b496a77266fcb8"},
        )
        self.assertEqual(before["peer_ids"], after["peer_ids"])
        self.assertEqual(before["counts"], {"failed": 200})
        self.assertEqual(after["counts"], {"pass": 200})
        for row in after["sessions"]:
            sent = after["traces"][row["trace"]]["sent"]
            self.assertIn(32768, sent)
            self.assertIn(65535, sent)

    def test_patched_matrix(self):
        replaced = set(SIGNING_FIXES) | {"kotlin"}
        rows = [
            row
            for row in self.read("original")["sessions"]
            if row["adapter"] not in replaced
        ]
        rows.extend(self.read("fixed")["sessions"])
        rows.extend(self.read("kotlin-fixed")["sessions"])
        self.assertEqual(
            Counter((r["adapter"], r["role"], r["status"]) for r in rows),
            {(peer, role, "pass"): 100 for peer in run.ALL_PEERS for role in run.ROLES},
        )

    def test_kotlin_handshakes(self):
        transport_run = self.read("kotlin-fixed")
        report = self.read("kotlin-handshakes")
        self.assertEqual(report["versions"], transport_run["versions"])
        self.assertEqual(report["kotlin_control"]["status"], "pass")
        fixtures = json.loads(run.AUTH_VECTORS.read_text())["cases"]
        for section, key, values in (
            ("sessions", "iteration", range(1, 101)),
            ("payload_sessions", "fixture", [f["name"] for f in fixtures]),
        ):
            expected = list(itertools.product(values, run.ROLES))
            self.assertEqual(report[section + "_passed"], len(expected))
            self.assertEqual(report[section + "_expected"], len(expected))
            self.assertEqual([(r[key], r["role"]) for r in report[section]], expected)
            for row in report[section]:
                self.assertEqual(row["adapter"], "kotlin")
                self.assertEqual(row["status"], "pass")
                self.assertEqual(
                    [row["adapter_authenticated"], row["ethlib_authenticated"]],
                    transport_run["peer_ids"],
                )
                hashes = row["adapter_handshake_hashes"]
                self.assertEqual(len(hashes), 3)
                self.assertEqual(hashes, row["ethlib_and_wire_hashes"])
                self.assertEqual(row["echo_bytes"], [6, 256, 4096])

    def test_standalone_kotlin_records(self):
        for n in (32751, 32752, 65519):
            report = self.read(f"kotlin-{n}")
            self.assertEqual(report["sizes"], [n])
            self.assertEqual(report["ethlib_plaintext_limit"], 65519)
            self.assertEqual([r["role"] for r in report["sessions"]], list(run.ROLES))
            for row in report["sessions"]:
                self.assertEqual(row["adapter"], "kotlin")
                if n == 32751:
                    self.assertEqual(row["status"], "pass")
                    transport.check_trace([n], report["traces"][row["trace"]], 65519)
                else:
                    self.assertEqual(row["status"], "failed")
                    self.assertEqual(
                        row["partial_trace"], {"sent": [n + 16], "received": []}
                    )
