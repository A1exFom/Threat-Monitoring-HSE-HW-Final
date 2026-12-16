"""Чтение входящих предупреждений из учебного журнала Suricata."""

import json
from ipaddress import ip_address
from pathlib import Path

import pandas as pd


def count_alerts(path: Path) -> pd.Series:
    """Вернуть число предупреждений для каждого внешнего адреса за весь лог."""
    addresses = []
    with path.open(encoding="utf-8-sig") as log:
        for number, line in enumerate(log, start=1):
            try:
                event = json.loads(line)
                if event["event_type"] != "alert":
                    continue
                source = ip_address(event["src_ip"])
                destination = ip_address(event["dest_ip"])
            except (ValueError, KeyError, TypeError):
                print(f"Пропущена некорректная запись в строке {number}.")
                continue

            if (source.is_global and not source.is_multicast
                    and destination.is_private):
                addresses.append(str(source))

    counts = pd.Series(addresses, dtype="string").value_counts(sort=False)
    return counts.sort_values(ascending=False, kind="stable")
