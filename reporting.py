"""Сохранение результатов анализа учебного журнала."""

import json
from pathlib import Path

from matplotlib.figure import Figure


def save_report(results: list, directory: Path) -> None:
    """Сохранить все проверки в JSON и график для первой десятки."""
    directory.mkdir(exist_ok=True)
    report = {
        "synthetic_log": False,
        "incoming_alerts": sum(r["alerts"] for r in results),
        "unique_ips": len(results),
        "virustotal_checked": sum(r["malicious"] is not None for r in results),
        "results": results,
    }
    (directory / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    top = [row for row in results if row["in_top_10"]]
    figure = Figure(figsize=(9, 5), tight_layout=True)
    axes = figure.subplots()
    axes.set_title("Suricata · Топ-10 внешних IP за 24 часа", pad=15)
    if top:
        bars = axes.barh(
            [row["ip"] for row in top],
            [row["alerts"] for row in top],
            color="#137777",
            height=0.6,
        )
        axes.invert_yaxis()
        axes.set_xlabel("Входящие предупреждения (логарифмическая шкала)")
        axes.set_xscale("log")
        axes.set_xlim(0.7, max(row["alerts"] for row in top) * 2)
        axes.set_axisbelow(True)
        axes.grid(axis="x", alpha=0.25)
        for bar in bars:
            axes.annotate(
                str(int(bar.get_width())),
                (bar.get_width(), bar.get_y() + bar.get_height() / 2),
                xytext=(5, 0),
                textcoords="offset points",
                va="center",
            )
    else:
        axes.set_axis_off()
        axes.text(0.5, 0.5, "Предупреждений нет", ha="center")
    figure.savefig(directory / "top_ips.png", dpi=150)
