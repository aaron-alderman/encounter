"""Verify the published Encounter benchmark baseline using the standard library."""
import hashlib
import json
import math
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parent

def require(condition, message):
    if not condition:
        raise SystemExit(message)

def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))

sums = {}
for line in (ROOT / "SHA256SUMS").read_text().splitlines():
    digest, name = line.split("  ", 1)
    require(Path(name).name == name and name not in sums, "Invalid checksum entry")
    sums[name] = digest
require(set(sums) == {file.name for file in ROOT.iterdir() if file.is_file()} - {"SHA256SUMS"},
        "Incomplete checksum inventory")
for name, digest in sums.items():
    require(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, f"Checksum differs for {name}")

report = load("baseline.json")
pins = load("artifact-pins.json")
coverage = load("coverage.json")
proof = load("assurance-budgets.json")
require(report["pins"] == pins and len(pins) == 154, "Artifact pins differ")
cases = {case["id"]:case for case in report["cases"]}
require(len(cases) == len(report["cases"]) == 52 and report["trials"] == 15 and report["workers"] == 1,
        "Full run evidence is missing")
ratios = {}
for name, case in cases.items():
    for variant, evidence in case["variants"].items():
        samples = evidence["samples"]
        require(len(samples) == report["trials"], f"Missing raw samples for {name}/{variant}")
        require(median(row["wall_ms"] for row in samples) == evidence["median_wall_ms"],
                f"Median differs for {name}/{variant}")
    comparison = case["comparison"]
    if comparison["kind"] == "rust":
        e = case["variants"][comparison["candidate"]]
        r = case["variants"][comparison["baseline"]]
        require(e["median_wall_ms"] < 2 * r["median_wall_ms"], f"{name} misses the 2× target")
        ratio = e["median_wall_ms"] / r["median_wall_ms"]
        require(math.isclose(ratio, e["rust_gap"]["wall_ratio"], rel_tol=1e-14), f"Ratio differs for {name}")
        ratios[name] = ratio
ranking = report["rust_ranking"]
require(len(ratios) == len(ranking) == 49 and set(ranking) == set(ratios), "Ranked workload coverage differs")
require([ratios[name] for name in ranking] == sorted(ratios.values(), reverse=True), "Rust ranking is out of order")
require(coverage["features"] == report["coverage"] and len(report["coverage"]) == 74, "Coverage catalogue differs")
for item in report["coverage"].values():
    require(item["verified_cases"] and set(item["verified_cases"]) <= cases.keys(), "Feature evidence is missing")
require(pins[proof["fixture"]] == proof["fixture_sha256"], "Exact proof fixture pin differs")
summary = report["checks"]["assurance_exact_fuel"]
require(summary["cases"] == 19 and summary["exact"] and summary["one_below"], "Exact proof summary differs")
rows = proof["exact_cases"]
require(len(rows) == len({row["case"] for row in rows}) == 19, "Exact proof evidence is incomplete")
def verify_refusal(observed, reason):
    require(observed["reason"] == reason and observed["exit_code"] != 0 and observed["stdout_empty"], "Refusal differs")
for row in rows:
    observed = row["observed_exact"]
    if row["expected_outcome"] == "ok":
        require(observed["exit_code"] == 0 and observed["reply"] == {"fuel":0,"value":row["expected_result"]},
                f"Exact reply differs for {row['case']}")
    else:
        verify_refusal(observed, row["expected_result"])
    lower = row["one_unit_below"]
    require(lower["fuel"] == row["cutoff"] - 1, "One-below fuel differs")
    verify_refusal(lower, "meter-exhausted")
batches = {row["case"]:row for row in proof["batch_boundaries"]}
cutoffs = {"assurance.acyclicity.batch64":20611, "assurance.reachability.batch64":46608}
require(batches.keys() == cutoffs.keys(), "Batch boundary coverage differs")
for name, cutoff in cutoffs.items():
    row = batches[name]
    require(row["fixture_sha256"] == cases[name]["variants"]["encounter"]["input_sha256"], "Batch fixture differs")
    require(row["cutoff"] == cutoff and row["exact_batch_replies"] == [{"fuel":i%3,"value":True} for i in range(64)],
            "Varying-fuel replies differ")
    failed = row["atomic_refusal"]
    require(failed["item"] == 64 and failed["fuel"] == cutoff-1, "Atomic boundary differs")
    verify_refusal(failed, "meter-exhausted")
print("Verified 52 workloads, all 49 Rust ratios under 2×, 74 feature checks, 19 exact cutoffs and both 64-proof batch boundaries.")
