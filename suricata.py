"""Чтение входящих предупреждений из учебного журнала Suricata."""

import json
import logging
from collections import defaultdict
from ipaddress import ip_address
from pathlib import Path

import pandas as pd


def summarize_alerts(path: Path) -> tuple:
    """Вернуть частоты и наборы категорий по внешним адресам."""
    records = 0
    addresses = []
    categories = defaultdict(set)
    with path.open("rb") as log:
        for number, line in enumerate(log, start=1):
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError
                records += 1
                if event["event_type"] != "alert":
                    continue
                source = ip_address(event["src_ip"])
                destination = ip_address(event["dest_ip"])
            except (ValueError, KeyError, TypeError):
                logging.warning("Пропущена строка %s", number)
                continue

            if (source.is_global and not source.is_multicast
                    and destination.is_private):
                address = str(source)
                addresses.append(address)
                alert = event.get("alert")
                if isinstance(alert, dict):
                    category = alert.get("category")
                    if isinstance(category, str) and category.strip():
                        categories[address].add(category.strip())

    counts = pd.Series(addresses, dtype="string").value_counts(sort=False)
    counts.attrs["records"] = records
    return counts.sort_values(ascending=False, kind="stable"), categories
