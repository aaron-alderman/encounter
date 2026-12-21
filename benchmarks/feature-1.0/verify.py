"""Verify the published baseline evidence without the benchmark binaries."""
from pathlib import Path
from hashlib import sha256
import json

root = Path(__file__).resolve().parent
for line in (root/"SHA256SUMS").read_text().splitlines():
    pin, name = line.split("  ", 1)
    assert Path(name).name == name
    assert sha256((root/name).read_bytes()).hexdigest() == pin, name

load = lambda name: json.loads((root/name).read_text())
baseline, features, pins = load("baseline.json"), load("coverage.json")["features"], load("artifact-pins.json")
cases = {case["id"]:case for case in baseline["cases"]}
assert len(cases) == len(baseline["cases"]) == 52
assert len(features) == 74 and len({case["suite"] for case in cases.values()}) == 8
assert sum("rust" in case["variants"] for case in cases.values()) == 35
assert baseline["workers"] == 1 and baseline["trials"] == 9
assert baseline["checks"]["assurance_exact_fuel"]["cases"] == 19
assert baseline["checks"]["assurance_exact_fuel"]["exact"]
assert baseline["checks"]["assurance_exact_fuel"]["one_below"]
for name, feature in features.items():
    assert feature["cases"] == feature["verified_cases"] and feature["cases"]
    assert all(name in cases[case]["features"] for case in feature["cases"])
for case in cases.values():
    for variant in case["variants"].values():
        assert len(variant["wall_samples_ms"]) == len(variant["cpu_samples_ms"]) == baseline["trials"]
        if "image_artifact" in variant:
            assert variant["image_sha256"] == pins[variant["image_artifact"]]
            assert variant["image_opens_single_process"] == 1
print("Encounter Feature Benchmark 1.0 evidence verified.")
