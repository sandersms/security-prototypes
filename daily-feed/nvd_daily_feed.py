#!/usr/bin/env python3
"""Fetch CVEs newly published by NIST NVD since the previous successful run."""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_STATE = Path.home() / ".nvd_daily_feed_last_run"
DEFAULT_OUTPUT = Path("nvd_daily_feed.json")
PAGE_SIZE = 500


def utc_now() -> datetime:
    """Determine the date and time"""
    return datetime.now(timezone.utc)


def parse_timestamp(value: str) -> datetime:
    """Adjust the time from ISO format"""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def nvd_timestamp(value: datetime) -> str:
    """Adjust the time related to timezone"""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def load_start(state_file: Path, end: datetime) -> datetime:
    """Check the timestamp stored for the daily feed to determine action"""
    if state_file.exists():
        try:
            return parse_timestamp(state_file.read_text().strip())
        except (ValueError, OSError):
            print(f"Warning: ignoring invalid state file: {state_file}", file=sys.stderr)
    return end - timedelta(days=1)


def fetch_page(start: datetime, end: datetime, index: int, api_key: str | None) -> dict:
    """Retrieve the data from the site for checking of the feed"""
    params = {
        "pubStartDate": nvd_timestamp(start),
        "pubEndDate": nvd_timestamp(end),
        "startIndex": index,
        "resultsPerPage": PAGE_SIZE,
    }
    headers = {"User-Agent": "nvd-daily-feed/1.0"}
    if api_key:
        headers["apiKey"] = api_key

    request = Request(f"{API_URL}?{urlencode(params)}", headers=headers)
    delay = 2
    for attempt in range(6):
        try:
            with urlopen(request, timeout=60) as response:
                return json.load(response)
        except HTTPError as exc:
            if exc.code != 429 or attempt == 5:
                raise
            retry_after = exc.headers.get("Retry-After")
            time.sleep(int(retry_after) if retry_after and retry_after.isdigit() else delay)
            delay = min(delay * 2, 60)
        except URLError:
            if attempt == 5:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 60)
    raise RuntimeError("NVD request failed")


def description(cve: dict) -> str:
    """Extract the description data from the location"""
    values = cve.get("descriptions", [])
    english = next((item.get("value", "") for item in values if item.get("lang") == "en"), None)
    return english or (values[0].get("value", "") if values else "")


def cvss(cve: dict) -> tuple[float | None, str]:
    """Get the cvss metric from the highest level key"""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            data = entries[0].get("cvssData", {})
            return data.get("baseScore"), data.get("baseSeverity", "")
    return None, ""


def normalize(item: dict) -> dict:
    """Normalize the data from database"""
    cve = item.get("cve", {})
    score, severity = cvss(cve)
    return {
        "cve_id": cve.get("id", ""),
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "status": cve.get("vulnStatus", ""),
        "severity": severity,
        "cvss_score": score,
        "description": description(cve),
        "references": [ref.get("url", "") for ref in cve.get("references", []) if ref.get("url")],
    }


def fetch_all(start: datetime, end: datetime, api_key: str | None) -> list[dict]:
    """Fetch the daily feed data from the database"""
    records: list[dict] = []
    index = 0
    total = None
    while total is None or index < total:
        page = fetch_page(start, end, index, api_key)
        total = page.get("totalResults", 0)
        records.extend(normalize(item) for item in page.get("vulnerabilities", []))
        index += page.get("resultsPerPage", PAGE_SIZE)
        if not page.get("vulnerabilities"):
            break
        if index < total:
            time.sleep(0.7 if api_key else 6.0)
    return records


def write_json(path: Path, start: datetime, end: datetime, records: list[dict]) -> None:
    """Write the JSON file"""
    payload = {
        "source": "NIST National Vulnerability Database",
        "retrieved_at": nvd_timestamp(utc_now()),
        "published_window": {"start": nvd_timestamp(start), "end": nvd_timestamp(end)},
        "total_results": len(records),
        "vulnerabilities": records,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def write_csv(path: Path, records: list[dict]) -> None:
    """Write the CSV file data"""
    fields = ["cve_id", "published", "last_modified", "status", "severity", "cvss_score",
               "description", "references"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for record in records:
            row = record.copy()
            row["references"] = " | ".join(row["references"])
            writer.writerow(row)


def main() -> int:
    """Main for NVD daily feed function"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("json", "csv"), default="json")
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--state-file", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--since", help="Override start time, ISO-8601; e.g. 2026-09-15T17:00:00Z")
    args = parser.parse_args()

    end = utc_now()
    start = parse_timestamp(args.since) if args.since else load_start(args.state_file, end)
    if start >= end:
        raise SystemExit("Start time must be earlier than end time")

    output = args.output or (DEFAULT_OUTPUT.with_suffix(".csv") if args.format == "csv" else DEFAULT_OUTPUT)
    records = fetch_all(start, end, os.getenv("NVD_API_KEY"))
    output.parent.mkdir(parents=True, exist_ok=True)
    if args.format == "csv":
        write_csv(output, records)
    else:
        write_json(output, start, end, records)

    # Advance the watermark only after the output was written successfully.
    args.state_file.parent.mkdir(parents=True, exist_ok=True)
    args.state_file.write_text(nvd_timestamp(end) + "\n")
    print(f"Wrote {len(records)} CVEs to {output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (HTTPError, URLError, TimeoutError) as error:
        print(f"NVD request failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
