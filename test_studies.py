"""Regression tests for the two 100-session schedules and their archived evidence."""

import itertools
import json
import unittest
from collections import Counter
from unittest.mock import patch

import delivery
import run
import studies
import transport
from test_all import FIXES

C_READER = "8b015dbc9a0cca1aeb1071d578029d7004c28f42"
C_BOTH = "3931ff3a575031dafdae6f9223f7a11e199771fb"


class FieldOrders(unittest.TestCase):
    def test_orders_change_only_whole_fields(self):
        variants = studies.permutations()
        self.assertEqual(len(variants), 42)
        self.assertEqual(len({entry[3] for entry in variants.values()}), 42)
        shapes = Counter()
        for label, (endpoint, original, payload, _) in variants.items():
            name, order = label.split("/")
            parts = studies.fixture_fields(original)
            self.assertCountEqual(map(int, order), parts.keys())
            self.assertEqual(payload, b"".join(parts[int(k)] for k in order))
            self.assertEqual(original == payload, order in ("12", "124"))
            self.assertEqual(4 in parts, endpoint["extensions"] is not None)
            shapes[name.split("-")[0]] += 1
        self.assertEqual(shapes, {"omitted": 6, "empty": 18, "yamux": 18})

    def test_keep_the_fixture_parser_narrow(self):
        for payload in [
            b"",
            b"\x0a",
            b"\x0a\x01",
            b"\x0a\x00" * 2,
            b"\x12\x00\x0a\x00",
            b"\x0a\x80\x01",
        ]:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                studies.fixture_fields(payload)


class StreamDelivery(unittest.TestCase):
    def test_nonempty_fragments_in_original_order(self):
        frame = run.framed([bytes(range(24))])
        for mode, lengths in (
            ("prefix", [1, 25]),
            ("body", [6, 20]),
            ("tag", [10, 16]),
            ("baseline", [26]),
        ):
            pieces = delivery.chunks(mode, frame, True)
            self.assertEqual(list(map(len, pieces)), lengths)
            self.assertEqual(b"".join(pieces), frame)
        self.assertEqual(delivery.chunks("tag", frame, False), [frame])
        short = run.framed([bytes(17)])
        self.assertEqual(delivery.chunks("body", short, True), [short])

    def test_batches_do_not_cross_rounds(self):
        for mode in delivery.MODES:
            groups = iter(delivery.outgoing(mode))
            for total in (1, 3, 32):
                remaining = total
                while remaining:
                    style, n = next(groups)
                    self.assertIn(n, range(1, min(3, remaining) + 1))
                    if n > 1:
                        self.assertEqual(style, "coalesced")
                    remaining -= n
            self.assertIsNone(next(groups, None))

    def test_replay_checks_each_direction(self):
        tx, rx = (
            delivery.Channel("prefix", True, True),
            delivery.Channel("prefix", False, False),
        )
        for channel, bodies in ((tx, [b"a", b"bc"]), (rx, [b"def"])):
            channel.bodies = bodies
            channel.writes = [run.framed(bodies)[:1], run.framed(bodies)[1:]]
        encoded = [
            bytes.fromhex("00000002"),
            b"a",
            b"bc",
            bytes.fromhex("00000001"),
            b"def",
        ]
        with patch.object(run, "records", return_value=encoded) as decoder:
            delivery.compare_streams(tx, rx)
            decoder.assert_called_once_with(
                run.ORACLE, "stream-check", [*tx.writes, b"", *rx.writes, b""]
            )
            decoder.return_value = encoded[:-1]
            with self.assertRaisesRegex(ValueError, "Lean stream"):
                delivery.compare_streams(tx, rx)
            tx.writes.reverse()
            with self.assertRaisesRegex(ValueError, "delivery changed"):
                delivery.compare_streams(tx, rx)


class RecordedStudies(unittest.TestCase):
    def read(self, name, plan, peers=run.ALL_PEERS, c_revision=FIXES["c"]):
        report = json.loads(
            (run.ROOT / "results" / "studies" / f"{name}.json").read_text()
        )
        study = "delivery" if name == "delivery" else "order"
        self.assertEqual(report["study"], study)
        self.assertEqual(report["suite"], run.SUITE.decode())
        self.assertEqual(report["peers"], list(peers))
        self.assertEqual(report["completion_checks"], list(run.COMPLETION_CHECKS))
        pins = run.versions(peers)
        if peers == run.ALL_PEERS:
            pins["kotlin-libp2p"] = "7be3b2cc4da1b132257a69d1e4b496a77266fcb8"
            for peer in ("dotnet", "zig"):
                pins[peer + "-libp2p"] = FIXES[peer]
        pins["c-libp2p"] = c_revision
        self.assertEqual(report["versions"], pins)
        case = run.signed_fixtures()[0]
        self.assertEqual(
            report["peer_ids"], [case[role]["peer_id"] for role in run.ROLES]
        )
        self.assertEqual(report["schedule"], plan)
        self.assertEqual(report["sessions_per_role"], 100)
        self.assertEqual(len(plan), 100)
        rows = report["sessions"]
        self.assertEqual(len(rows), 100 * len(peers) * len(run.ROLES))
        self.assertEqual(report["counts"], Counter(row["status"] for row in rows))
        expected = itertools.product(enumerate(plan, 1), peers, run.ROLES)
        checkpoints = 0
        for row, ((iteration, label), name, role) in zip(rows, expected, strict=True):
            self.assertEqual(
                (row["iteration"], row["case"], row["adapter"], row["role"]),
                (iteration, label, name, role),
            )
            if row["status"] == "pass":
                self.assertEqual(len(row["handshake_bytes"]), 3)
                self.assertEqual(len(row["hashes"]), 3)
                for digest in row["hashes"]:
                    self.assertRegex(digest, r"^[0-9a-f]{64}$")
                checkpoints += 3
            else:
                self.assertNotIn("hashes", row)
        self.assertEqual(report["checkpoints"], checkpoints)
        return report

    def order_report(self, name, revision, peers=run.ALL_PEERS):
        report = self.read(name, studies.order_plan(), peers, revision)
        self.assertEqual(report["echo_bytes"], [6, 256, 4096])
        variants = studies.permutations()
        self.assertEqual(
            report["payload_sha256"], {k: v[3] for k, v in variants.items()}
        )
        self.assertEqual(
            Counter(report["schedule"]), {k: 2 for k in variants} | {"fresh": 16}
        )
        return report

    def check_original_reader(self, report):
        for row in report["sessions"]:
            order = row["case"].split("/")[-1]
            if row["adapter"] == "c" and order not in ("12", "124", "fresh"):
                self.assertEqual(row["status"], "failed")
                self.assertIn("C Noise handshake returned -2", row["error"])
                self.assertEqual(
                    len(row["handshake_bytes"]), 2 if row["role"] == "initiator" else 3
                )
            else:
                self.assertEqual(row["status"], "pass")

    def test_recorded_orders(self):
        before = self.order_report("order", FIXES["c"])
        self.assertEqual(before["counts"], {"pass": 3668, "failed": 132})
        self.assertEqual(before["checkpoints"], 11004)
        self.check_original_reader(before)
        after = self.order_report("order-fixed", C_BOTH)
        self.assertEqual(after["counts"], {"pass": 3800})
        self.assertEqual(after["checkpoints"], 11400)

    def test_c_order_comparison(self):
        before = self.order_report("c-order-before", FIXES["c"], ["c"])
        self.assertEqual(before["counts"], {"pass": 68, "failed": 132})
        self.assertEqual(before["checkpoints"], 204)
        self.check_original_reader(before)
        after = self.order_report("c-order-after", C_BOTH, ["c"])
        self.assertEqual(after["counts"], {"pass": 200})
        self.assertEqual(after["checkpoints"], 600)

    def test_c_reader_without_der_sender(self):
        control = self.order_report("c-order-reader-only", C_READER, ["c"])
        self.assertEqual(control["counts"], {"identity_rejected": 200})
        self.assertEqual(control["checkpoints"], 0)
        for row in control["sessions"]:
            identity = row["identity"]
            self.assertEqual(identity["signature_bytes"], 64)
            self.assertTrue(identity["expected_identity_key"])
            self.assertTrue(identity["compact_as_der_verified"])

    def test_recorded_streams(self):
        report = self.read("delivery", delivery.plan())
        self.assertEqual(report["counts"], {"pass": 3800})
        self.assertEqual(report["checkpoints"], 11400)
        self.assertEqual(
            Counter(report["schedule"]), {k: 16 for k in delivery.MODES} | {"mixed": 20}
        )
        for key, value in delivery.settings(run.ALL_PEERS).items():
            self.assertEqual(report[key], value)
        adapter_splits = ethlib_splits = batches = 0
        for row in report["sessions"]:
            self.assertIn(row["trace"], range(len(report["traces"])))
            trace = report["traces"][row["trace"]]
            transport.check_trace(delivery.SIZES, trace, delivery.LIMIT)
            self.assertEqual(trace["receive_nonces"], [1, 2, 3])
            adapter_splits += trace["to_adapter"]["confirmed_reads"]
            ethlib_splits += trace["to_ethlib"]["confirmed_reads"]
            batches += trace["to_adapter"]["multi_frame_writes"]
            a, b, c = row["handshake_bytes"]
            tx, rx = ([b], [a, c]) if row["role"] == "initiator" else ([a, c], [b])
            self.check_writes(
                row["case"], trace["to_adapter"], tx + trace["sent"], True
            )
            self.check_writes(
                row["case"], trace["to_ethlib"], rx + trace["received"], False
            )
        self.assertEqual((adapter_splits, ethlib_splits, batches), (78660, 10336, 12616))

    def check_writes(self, mode, evidence, lengths, to_adapter):
        # A frame boundary missing from cumulative write lengths is a batch.
        frames = set(itertools.accumulate(n + 2 for n in lengths))
        writes = evidence["write_bytes"]
        ends = list(itertools.accumulate(writes))
        self.assertTrue(all(n > 0 for n in writes))
        self.assertEqual(ends[-1], max(frames))
        splits = len(set(ends) - frames)
        self.assertEqual(splits, evidence["split_points"])
        self.assertEqual(splits, evidence["confirmed_reads"])
        self.assertEqual(splits > 0, mode in ("prefix", "body", "tag", "mixed"))
        batches = sum(
            any(start < n < end for n in frames)
            for start, end in zip([0] + ends[:-1], ends, strict=True)
        )
        self.assertEqual(batches, evidence["multi_frame_writes"])
        self.assertEqual(batches > 0, to_adapter and mode in ("coalesced", "mixed"))
