import argparse
import csv
import json
import os
from datetime import datetime

import requests

try:
    from tabulate import tabulate
except ImportError:
    tabulate = None


# URLHaus JSON feed (more reliable than /downloads/json/ in some cases)
URLHAUS_JSON_URL = "https://urlhaus.abuse.ch/downloads/json_online/"


def fetch_urlhaus(limit: int = 20):
    """
    Fetch recent malicious URLs from URLHaus (JSON feed).
    """
    headers = {
        "User-Agent": "CYB333-ThreatIntelTool/1.0 (student project)"
    }

    try:
        resp = requests.get(URLHAUS_JSON_URL, headers=headers, timeout=20)
        resp.raise_for_status()
    except requests.RequestException as e:
        raise RuntimeError(f"Network/API error: {e}") from e

    # Sometimes servers return HTML (block page) instead of JSON.
    # This will catch that and show a snippet of what came back.
    try:
        data = resp.json()
    except ValueError:
        snippet = resp.text[:200].replace("\n", " ")
        raise RuntimeError(f"Feed did not return JSON. First 200 chars: {snippet}")

    urls = data.get("urls") or data.get("data") or []
    return urls[:limit]


def normalize_items(items):
    """
    Normalize URLHaus items into a consistent structure for printing/exporting.
    """
    results = []
    for it in items:
        results.append({
            "type": "url",
            "value": it.get("url"),
            "source": "URLHaus",
            "first_seen": it.get("date_added") or it.get("firstseen") or it.get("dateadded"),
            "status": it.get("url_status") or it.get("status"),
            "threat": it.get("threat") or it.get("tags"),
        })
    return results


def print_results(rows):
    """
    Print results to the terminal.
    """
    if not rows:
        print("No results found.")
        return

    headers = ["type", "value", "source", "first_seen", "status", "threat"]

    if tabulate:
        table = [[row.get(h, "") for h in headers] for row in rows]
        print(tabulate(table, headers=headers, tablefmt="github"))
    else:
        print(" | ".join(headers))
        print("-" * 120)
        for row in rows:
            print(" | ".join(str(row.get(h, "")) for h in headers))


def export_json(rows, filename):
    os.makedirs("outputs", exist_ok=True)
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)
    print(f"Saved JSON report to: {filename}")


def export_csv(rows, filename):
    os.makedirs("outputs", exist_ok=True)
    if not rows:
        print("No rows to export.")
        return

    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(f"Saved CSV report to: {filename}")


def main():
    parser = argparse.ArgumentParser(description="Threat Intel Collector (URLHaus)")
    parser.add_argument("--limit", type=int, default=20, help="Number of results to retrieve")
    parser.add_argument("--export", choices=["none", "json", "csv"], default="none", help="Export format")
    args = parser.parse_args()

    raw_items = fetch_urlhaus(limit=args.limit)
    normalized = normalize_items(raw_items)

    print_results(normalized)

    if args.export != "none":
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        if args.export == "json":
            export_json(normalized, f"outputs/report_{timestamp}.json")
        elif args.export == "csv":
            export_csv(normalized, f"outputs/report_{timestamp}.csv")


if __name__ == "__main__":
    main()
