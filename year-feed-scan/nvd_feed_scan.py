"""This module processes the NVD JSON feed file specified against a whitelist of products"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
DEFAULT_OUTPUT = Path(f"nvd_feed_{timestamp}.json")
WHITELIST_FILE = "whitelist.txt"


def utc_now() -> datetime:
    """Get the UTC date and time"""
    return datetime.now(timezone.utc)


def nvd_timestamp(value: datetime) -> str:
    """Adjust the timestamp for the Timezone"""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def get_whitelist(filename):
    """Retrieve the whitelist of products to check"""
    try:
        with open(filename, 'r', encoding='utf-8') as file:
            return [line.strip() for line in file if line.strip()]

    except FileNotFoundError:
        print(f"file '{filename}' not found")
        sys.exit(1)
    except PermissionError:
        print("No permission to read file")
        sys.exit(1)


def get_nvd_feed(filename):
    """Extract the vulnerability information from the nvd json feed file"""
    try:
        with open(filename, 'r', encoding='utf-8') as file:
            data = json.load(file)
            return data

    except FileNotFoundError:
        print(f"file '{filename}' not found")
        sys.exit(1)
    except PermissionError:
        print("No permission to read file")
        sys.exit(1)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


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


def affected_vendor_products(cve: dict) -> dict:
    """Find the affected vendor and product information"""
    records: dict[tuple, dict] = {}

    for match in cve.get("affected", []):
        for item in match.get("affectedData", []):
            vendor = item.get("vendor", "")
            product = item.get("product", "")
            versions: list[dict] = []

            for vers in item.get("versions", []):
                if vers.get("status", "") == "affected":
                    afflicted = {
                        "version": vers.get("version", ""),
                        "before": vers.get("lessThan", ""),
                    }
                    versions.append(afflicted)

            records = {
                "vendor": vendor,
                "product": product,
                "versions": versions,
            }

    return records


def normalize(item: dict) -> dict:
    """Pull together the desired data in a normalized package"""
    cve = item.get("cve", {})
    score, severity = cvss(cve)
    affected = affected_vendor_products(cve)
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


def fetch_vulns(data, whitelist):
    """Extract and process the vulnerability information"""
    records: list[dict] = []

    for item in data.get("vulnerabilities"):
        record = normalize(item)
        if record.get("status", "").lower() != "rejected":
            product = f"{record['product']}".lower()
            if any(prod.lower() in product for prod in whitelist):
                records.append(record)
    return records


def write_json(path: Path, published: datetime, records: list[dict]) -> None:
    """Write the information to a JSON file"""
    payload = {
        "source": "NIST National Vulnerability Database",
        "retrieved_at": nvd_timestamp(utc_now()),
        "published_window": published,
        "total_results": len(records),
        "vulnerabilities": records,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def main():
    """Process the specified file from the input parameters"""
    parser = argparse.ArgumentParser(description="Process the NVD Vulnerability Feed File and Scan")
    parser.add_argument("--filename",
                         type=str,
                         default="nvdcve-2.0-2026.json",
                         help="NVD file nvdcve-2.0-2026.json")

    args = parser.parse_args()
    print(f"Processing NVD file {args.filename} ...")
    raw_feed = get_nvd_feed(args.filename)
    filetime = raw_feed.get("timestamp")
    total = raw_feed.get("totalResults")
    print(f"total entries {total} to process")

    whitelist = get_whitelist(WHITELIST_FILE)
    records = fetch_vulns(raw_feed, whitelist)

    output = DEFAULT_OUTPUT

    if not records:
        print("Warning: No vulnerabilities found or table structure differed.")
        sys.exit(1)
    else:
        print(f"Extracted {len(records)} vulnerabilities.")
        write_json(output, filetime, records)
        print(f"Successfully saved to {output}")


if __name__ == "__main__":
    main()
