"""Connect the libp2p Noise XX adapters directly or summarize a saved CSV."""

import argparse
import asyncio
import csv
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import run

SOURCES = ("dotnet", "zig")
OTHERS = ("go", "rust", "js", "nim", "jvm", "python", "swift")
# Public fixture identities 1 and 2, also returned by the Lean oracle's ids mode.
ONE = "16Uiu2HAm3cuhhRL2msUuLF62KRSfneFDx94RsuouyW25Ho42cFMq"
TWO = "16Uiu2HAm8kegYGp6XeybmZAuNcnLosyjsRwZ44yLgfEuqLqYL9zt"
SIGNATURE_ERRORS = {
    "rust": "BadSignature",
    "js": "Invalid payload signature",
    "nim": "Noise handshake signature verify failed",
    "python": "InvalidSignature",
    "swift": "invalidSignature",
}
FIELDS = (
    "run",
    "source",
    "source_role",
    "other",
    "iteration",
    "source_signature_s",
    "status",
    "other_signature_error",
    "completed_all_echoes",
)


def schedule(phase, repeat, others=None):
    if phase in ("both", "stock"):
        for i in range(1, repeat + 1):
            for source in (*SOURCES, "python"):
                if source == "python" and i > 5:
                    continue
                for other in others or OTHERS + SOURCES:
                    yield "stock", source, "initiator", other, i
    if phase in ("both", "observed"):
        for i in range(1, repeat + 1):
            for source in SOURCES:
                for role in run.ROLES:
                    for other in others or OTHERS:
                        yield "observed", source, role, other, i


def read_observation(log):
    """Require one observation, including when the remote peer closed the pipe."""
    lines = log.splitlines()
    flags = [line for line in lines if line.startswith(b"LOW_S=")]
    if flags not in ([b"LOW_S=true"], [b"LOW_S=false"]):
        raise ValueError(f"expected a single LOW_S flag, got {flags!r}")
    lines.remove(flags[0])
    return ("low" if flags[0] == b"LOW_S=true" else "high"), b"\n".join(lines)


async def session(phase, source, role, other, iteration):
    row = {
        "run": phase,
        "source": source,
        "source_role": role,
        "other": other,
        "iteration": iteration,
        "source_signature_s": "unobserved",
        "status": "failed",
        "other_signature_error": "",
        "completed_all_echoes": "no",
    }
    binary = run.PEERS[source]
    if phase == "observed":
        binary = run.ROOT / ".cache/direct" / f"{source}-peer"
    opposite = "responder" if role == "initiator" else "initiator"
    try:
        left, right, sent, received = await run.exchange(
            [binary, role, TWO, "--control"], [run.PEERS[other], opposite, ONE]
        )
        source_code, source_log = left
        other_code, other_log = right
        if phase == "observed":
            row["source_signature_s"], source_log = read_observation(source_log)
            marker = SIGNATURE_ERRORS.get(other)
            if other_code and marker and marker.encode() in other_log:
                row["other_signature_error"] = marker
        if source_code or other_code:
            if not row["other_signature_error"]:
                print(
                    f"{phase} {source} {role} vs {other} #{iteration}: "
                    f"{source_log[-160:]!r} | {other_log[-160:]!r}",
                    file=sys.stderr,
                )
            return row
        messages = run.handshake_records(opposite, sent, received)
        run.match(
            "source IDs and hashes",
            json.loads(source_log),
            run.expected_peer(ONE, TWO, messages),
        )
        run.match(
            "other IDs and hashes",
            json.loads(other_log),
            run.expected_peer(TWO, ONE, messages),
        )
        row.update(status="pass", completed_all_echoes="yes")
    except run.CASE_ERRORS as exc:
        row["status"] = "error"
        print(
            f"{phase} {source} {role} vs {other} #{iteration}: {exc!r}", file=sys.stderr
        )
    return row


def summarize(rows):
    def ratio(group):
        return (
            f"{sum(r['status'] == 'pass' for r in group)}/{len(group)}"
            if group
            else "-"
        )

    print("Other peer | Stock .NET | Stock Zig | Observed low-s | Observed high-s")
    for peer in OTHERS:
        selected = [r for r in rows if r["other"] == peer]
        if not selected:
            continue
        stock = [r for r in selected if r["run"] == "stock"]
        observed = [r for r in selected if r["run"] == "observed"]
        counts = [ratio([r for r in stock if r["source"] == s]) for s in SOURCES]
        counts += [
            ratio([r for r in observed if r["source_signature_s"] == s])
            for s in ("low", "high")
        ]
        print(" | ".join([peer, *counts]))
    for phase in ("stock", "observed"):
        group = [r for r in rows if r["run"] == phase]
        if group:
            errors = sum(r["status"] == "error" for r in group)
            print(f"{phase}: {ratio(group)} passed overall, {errors} runner errors")
    for role in run.ROLES:
        failed = [
            r
            for r in rows
            if r["run"] == "observed"
            and r["source_role"] == role
            and r["other_signature_error"]
        ]
        if failed:
            print(
                f"{role}: {len(failed)} signature errors, "
                f"{sum(r['source_signature_s'] == 'high' for r in failed)} with high s"
            )


def metadata(cases):
    pins = run.versions({name for _, a, _, b, _ in cases for name in (a, b)})
    del pins["ethlib"]
    return {
        "conformance": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=run.ROOT, text=True
        ).strip(),
        "suite": run.SUITE.decode(),
        "versions": pins,
        "started_utc": {},
    }


async def collect(args):
    cases = list(schedule(args.phase, args.repeat, args.others))
    meta = metadata(cases)
    limit = asyncio.Semaphore(args.jobs)

    async def limited(case):
        async with limit:
            return await session(*case)

    rows = []
    for phase in ("stock", "observed"):
        batch = [case for case in cases if case[0] == phase]
        if batch:
            print(f"Running {len(batch)} {phase} sessions", flush=True)
            meta["started_utc"][phase] = datetime.now(UTC).isoformat()
            rows.extend(await asyncio.gather(*(limited(case) for case in batch)))
    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / "noise-direct.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    (args.output / "noise-direct.json").write_text(json.dumps(meta, indent=2) + "\n")
    summarize(rows)
    print(f"Results in {args.output}")
    if any(r["status"] == "error" for r in rows):
        return 2
    return int(any(r["status"] == "failed" for r in rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--summarize", type=Path, help="read a saved CSV without running peers"
    )
    parser.add_argument(
        "--phase", choices=("stock", "observed", "both"), default="both"
    )
    parser.add_argument(
        "--others", nargs="+", choices=OTHERS, help="limit the other peers"
    )
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--jobs", type=int, default=5)
    parser.add_argument("--output", type=Path, default=Path(".cache/direct-report"))
    args = parser.parse_args()
    if args.summarize:
        with args.summarize.open(newline="") as source:
            summarize(list(csv.DictReader(source)))
    else:
        if args.repeat < 1 or args.jobs < 1:
            parser.error("--repeat and --jobs must be positive")
        if args.others:
            args.others = tuple(dict.fromkeys(args.others))
        raise SystemExit(asyncio.run(collect(args)))
