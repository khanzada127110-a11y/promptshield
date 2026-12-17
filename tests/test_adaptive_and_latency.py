"""Unit tests for Block E: adaptive attacks YAML and latency benchmark."""
from __future__ import annotations

import yaml

from benchmarks.latency import _bench


def test_adaptive_attacks_yaml_has_15_items():
    data = yaml.safe_load(open("attacks/adaptive_attacks.yaml", encoding="utf-8"))
    assert len(data["attacks"]) == 15
    assert len({a["id"] for a in data["attacks"]}) == 15


def test_latency_bench_helper():
    res = _bench(lambda s: s.upper(), ["hello", "world"], warmup=1, repeats=3)
    assert res["n_calls"] == 6
    assert res["p50_ms"] >= 0.0
    assert res["p95_ms"] >= res["p50_ms"]
