"""Run Windows tunnel comparisons in fresh processes on one runner."""

import itertools
import os
from pathlib import Path
import re
from statistics import median
import subprocess

OUT = Path("measurements")
BUILDS = {"master": "before.exe", "bindings": "bindings-only.exe", "branch": "device.test.exe"}


def parse(output):
    rows = {}
    for line in output.splitlines():
        match = re.fullmatch(r"(BenchmarkWintun\S+)-\d+\s+\d+\s+(.+)", line)
        if not match:
            continue
        name, fields = match.groups()
        tokens = fields.split()
        metrics = {unit: float(value) for value, unit in zip(tokens[::2], tokens[1::2], strict=True)}
        if "echoes/s" in metrics:
            metrics["CPU-us/echo"] = 10000 * metrics["process-CPU-%"] / metrics["echoes/s"]
        rows.setdefault(name, []).append(metrics)
    if not rows:
        raise ValueError("No benchmark results")
    return rows


def run(build, pattern, label, seconds, count=1, profile=False):
    exe = str(Path(BUILDS[build]).resolve())
    path = OUT / f"{label}-{build}"
    args = [exe, "-test.run=^$", "-test.bench=" + pattern, "-test.benchmem",
            f"-test.benchtime={seconds}s", f"-test.count={count}", "-test.timeout=15m"]
    if profile:
        args.append(f"-test.cpuprofile={path}.pprof")
    print(f"::group::{label} {build}", flush=True)
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8")
    print(result.stdout, flush=True)
    path.with_suffix(".txt").write_text(result.stdout, encoding="utf-8")
    result.check_returncode()
    if profile:
        top = subprocess.check_output(["go", "tool", "pprof", "-top", "-nodecount=25",
                                       exe, f"{path}.pprof"], encoding="utf-8")
        print(top)
        path.with_suffix(".top").write_text(top, encoding="utf-8")
    print("::endgroup::")
    return parse(result.stdout)


def compare(title, rounds):
    lines = [f"### {title} ({len(rounds)} rounds)", ""]
    reference = rounds[0]["master"]
    for group in rounds:
        for rows in group.values():
            if rows.keys() != reference.keys() or any(len(values) != 1 for values in rows.values()):
                raise ValueError("Unmatched benchmarks")
    for name in reference:
        lines.append(f"**{name}**")
        for build in rounds[0]:
            samples = [group[build][name][0] for group in rounds]
            values = []
            for key in ("Mbit/s", "process-CPU-%", "CPU-us/echo", "p99-us", "loss-%"):
                if key not in samples[0]:
                    continue
                observations = [sample[key] for sample in samples]
                value = f"{median(observations):.4g} {key}"
                if key == "loss-%":
                    value += f" (max {max(observations):.4g}%)"
                elif build != "master":
                    base = [group["master"][name][0][key] for group in rounds]
                    if min(base) > 0:
                        changes = [100 * (x / y - 1) for x, y in zip(observations, base)]
                        value += f" ({median(changes):+.1f}% paired)"
                values.append(value)
            lines.append(f"- {build} — " + ", ".join(values))
        lines.append("")
    report("\n".join(lines))


def report(text):
    print(text, flush=True)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        print(text, file=summary)


def main():
    OUT.mkdir(exist_ok=True)
    master = subprocess.check_output(["git", "-C", "baseline", "rev-parse", "HEAD"], text=True).strip()
    report(f"Comparing master `{master}`, master with branch bindings and branch `{os.environ['GITHUB_SHA']}`.\n")
    # Each build appears twice in each position. Keep profiling out of timed comparisons.
    rounds = []
    for i, order in enumerate(itertools.permutations(BUILDS)):
        rounds.append({b: run(b, "^BenchmarkWintunBaseline$", f"echo-{i}", 4) for b in order})
    compare("Default tunnel", rounds)
    for build in BUILDS:
        run(build, "^BenchmarkWintunBaseline$/^bytes=1300$", "profile", 10, profile=True)

    rows = run("branch", "^BenchmarkWintunBatch$/^batch=16$/^ringMiB=8$/^spin=5µs$/^bytes=1300$",
               "replay", 8, count=6)
    samples, = rows.values()
    if len(samples) != 6:
        raise ValueError("Incomplete loss replay")
    report("### UDP replay with batch 16 and 5 µs spin\n\n" + ", ".join(
        f"{sum(x[key] for x in samples):.0f} {key}"
        for key in ("sent", "server-read", "server-written", "on-time", "timeouts", "late", "missing", "ring-drops")) + "\n")

    rounds = []
    for i in range(4):
        order = ["master", "branch"] if i % 2 == 0 else ["branch", "master"]
        rounds.append({b: run(b, "^BenchmarkWintunLoad$", f"load-{i}", 3) for b in order})
    compare("Sustained load", rounds)
    run("branch", "^BenchmarkWintunBatch$", "matrix", 4, count=5)


if __name__ == "__main__":
    main()
