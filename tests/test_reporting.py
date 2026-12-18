"""Проверки сохранения отчета и графиков."""

import csv
import json

import pytest

from main import analyze
from reporting import save_report


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_export(tmp_path, settings, fmt):
    """Проверить структуру отчета и сигнатуры PNG."""
    counts = {"1.1.1.1": 4}
    rows = analyze(counts, {"1.1.1.1": set()}, None, settings)
    save_report(rows, tmp_path, fmt)
    path = tmp_path / f"report.{fmt}"
    with path.open(encoding="utf-8-sig") as stream:
        if fmt == "json":
            assert json.load(stream)["results"] == rows
        else:
            assert next(csv.DictReader(stream))["risk_score"] == "10"
    for name in ("top_ips.png", "risk_levels.png"):
        assert (tmp_path / name).read_bytes().startswith(b"\x89PNG")
