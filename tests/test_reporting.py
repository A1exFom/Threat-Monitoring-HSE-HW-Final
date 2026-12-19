"""Проверки сохранения отчета и графиков."""

import csv
import json

import pytest

from main import analyze, report_directory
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


@pytest.mark.parametrize("checked, folder", [
    (0, "offline"), (3, "partial"), (10, ""),
])
def test_report_directory(settings, tmp_path, checked, folder):
    """Отделять неполные результаты и учитывать явный путь."""
    settings["output_dir"] = str(tmp_path)
    for target in (None, str(tmp_path)):
        path = report_directory(settings, target, checked, 10)
        assert path == tmp_path / folder
    custom = tmp_path / "custom"
    assert report_directory(settings, str(custom), checked, 10) == custom
