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
    """Get the UTC date and time"""
    return datetime.now(timezone.utc)


def parse_timestamp(value: str) -> datetime:
    """Adjust the time from ISO format"""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def nvd_timestamp(value: datetime) -> str:
    """Adjust the timestamp for the Timezone"""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def load_start(state_file: Path, end: datetime) -> datetime:
    """Load the state file to determine if checking is to be done"""
    if state_file.exists():
        try:
            return parse_timestamp(state_file.read_text().strip())
        except (ValueError, OSError):
            print(f"Warning: ignoring invalid state file: {state_file}", file=sys.stderr)
    return end - timedelta(days=1)


def fetch_page(start: datetime, end: datetime, index: int, api_key: str | None) -> dict:
    """Gather the data from the target site page"""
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
    """Extract the description data"""
    values = cve.get("descriptions", [])
    english = next((item.get("value", "") for item in values if item.get("lang") == "en"), None)
    return english or (values[0].get("value", "") if values else "")


def cvss(cve: dict) -> tuple[float | None, str]:
    """Extract the cvss score and metrics data"""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            data = entries[0].get("cvssData", {})
            return data.get("baseScore"), data.get("baseSeverity", "")
    return None, ""


def split_cpe23(criteria: str) -> list[str]:
    """Split a CPE 2.3 name on unescaped colons."""
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for char in criteria:
        if char == ":" and not escaped:
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
        escaped = (char == "\\") and not escaped
    fields.append("".join(current))
    return fields


def affected_vendor_products(cve: dict) -> dict:
    """Find the affected vendor and product information"""
    records: dict[tuple, dict] = {}

    for match in cve.get("affected", []):
        for item in match.get("affectedData", []):
            print(item)
            vendor = item.get("vendor", "")
            product = item.get("product", "")
            versions = item.get("versions", [])

#            for vers in match.get("versions", []):
#                print(vers)
#                if vers.get("status", "") == "affected":
#                    afflicted = {
#                        "version": vers.get("version", ""),
#                        "fixed": vers.get("lessThan", ""),
#                    }
#                    versions.append(afflicted)

            print(versions)
            records = {
                "vendor": vendor,
                "product": product,
                "versions": versions,
            }

    return records


def affected_products(cve: dict) -> list[dict]:
    """Find the affected product, vendor, and version fields"""
    found: dict[tuple, dict] = {}

    def visit(node: dict) -> None:
        for match in node.get("cpeMatch", []):
            criteria = match.get("criteria", "")
            fields = split_cpe23(criteria)
            if len(fields) < 6 or not criteria.startswith("cpe:2.3:"):
                continue
            vendor = fields[3].replace("\\", "")
            product = fields[4].replace("\\", "")
            version = fields[5].replace("\\", "")
            record = {
                "vendor": vendor,
                "product": product,
                "version": version,
                "vulnerable": match.get("vulnerable", True),
                "criteria": criteria,
            }
            for key in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"):
                if key in match:
                    record[key] = match[key]
            identity = tuple(sorted(record.items()))
            found[identity] = record
        for child in node.get("nodes", []):
            visit(child)

    for configuration in cve.get("configurations", []):
        visit(configuration)
    return sorted(found.values(), key=lambda item: (item["vendor"], item["product"], item["version"]))


def normalize(item: dict) -> dict:
    """Pull together the desired data in a normalized package"""
    cve = item.get("cve", {})
    score, severity = cvss(cve)
    affected = affected_vendor_products(cve)
#    products = affected_products(cve)
    return {
        "cve_id": cve.get("id", ""),
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "status": cve.get("vulnStatus", ""),
        "severity": severity,
        "cvss_score": score,
        "description": description(cve),
        "vendor": affected.get("vendor", ""),
        "product": affected.get("product", ""),
        "versions": affected.get("versions", []),
        "references": [ref.get("url", "") for ref in cve.get("references", []) if ref.get("url")],
    }


def fetch_all(start: datetime, end: datetime, api_key: str | None) -> list[dict]:
    """Pull the data and process"""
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
    """Write the information to a JSON file"""
    payload = {
        "source": "NIST National Vulnerability Database",
        "retrieved_at": nvd_timestamp(utc_now()),
        "published_window": {"start": nvd_timestamp(start), "end": nvd_timestamp(end)},
        "total_results": len(records),
        "vulnerabilities": records,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def write_csv(path: Path, records: list[dict]) -> None:
    """Write the data to a CSV file"""
    fields = ["cve_id", "published", "last_modified", "status", "severity", "cvss_score",
               "description", "vendors", "products", "references"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for record in records:
            row = record.copy()
            row["vendors"] = " | ".join(row["vendors"])
            row["products"] = json.dumps(row.pop("affected_products"), ensure_ascii=False)
            row["references"] = " | ".join(row["references"])
            writer.writerow(row)


def main() -> int:
    """Main daily cvss feed gathering function"""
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
