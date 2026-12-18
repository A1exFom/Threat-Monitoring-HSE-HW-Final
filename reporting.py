"""Сохранение результатов анализа учебного журнала."""

import csv
import json
from pathlib import Path

from matplotlib.figure import Figure

from risk import ACTIONS


def save_report(results: list, directory: Path, fmt: str = "json") -> None:
    """Сохранить отчет и два графика по результатам анализа."""
    directory.mkdir(parents=True, exist_ok=True)
    report = {
        "synthetic_log": False,
        "incoming_alerts": sum(r["alerts"] for r in results),
        "unique_ips": len(results),
        "virustotal_checked": sum(r["malicious"] is not None for r in results),
        "results": results,
    }
    if fmt == "csv":
        path = directory / "report.csv"
        with path.open("w", encoding="utf-8-sig", newline="") as stream:
            fields = list(results[0]) if results else ["ip", "alerts"]
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            for row in results:
                writer.writerow(dict(row, reasons=" | ".join(row["reasons"])))
    else:
        (directory / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    save_risk_chart(results, directory)
    save_top_chart(results, directory)


def save_top_chart(results: list, directory: Path) -> None:
    """Показать частоту предупреждений для выбранных адресов."""
    top = [row for row in results if row["selected_for_api"]]
    figure = Figure(figsize=(9, 5), tight_layout=True)
    axes = figure.subplots()
    axes.set_title(f"Suricata · Топ-{len(top)} внешних IP", pad=15)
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


def save_risk_chart(results: list, directory: Path) -> None:
    """Показать число уникальных IP каждого уровня, включая предварительные."""
    levels = list(ACTIONS)
    counts = [sum(r["risk_level"] == level for r in results)
              for level in levels]
    preliminary = sum(r["preliminary"] for r in results)
    figure = Figure(figsize=(8, 4), tight_layout=True)
    axes = figure.subplots()
    axes.set_title("Распределение IP по уровням риска", pad=14)
    axes.set_xlabel(
        f"Всего адресов: {len(results)} · "
        f"С предварительной оценкой: {preliminary}", labelpad=12
    )
    axes.set_ylabel("Число IP")
    axes.yaxis.get_major_locator().set_params(integer=True)
    axes.set_ylim(0, max(counts) + 1)
    bars = axes.bar(levels, counts, width=0.62,
                    color=["#167666", "#e5b638", "#de7127", "#bd3945"])
    for bar, count in zip(bars, counts):
        axes.text(bar.get_x() + bar.get_width() / 2, count + 0.1,
                  str(count), ha="center", va="bottom")
    figure.savefig(directory / "risk_levels.png", dpi=150)
