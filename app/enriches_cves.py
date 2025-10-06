import json
import os

# Update the paths to point to your data folder
DATA_DIR = r"C:\Users\VanithaS\Desktop\Cybersec-chatbot\data"
INPUT_FILE = os.path.join(DATA_DIR, "cves.jsonl")
OUTPUT_FILE = os.path.join(DATA_DIR, "cves_enriched.jsonl")

# Keywords for domain-specific categories
CATEGORIES = {
    "windows": ["microsoft", "windows"],
    "linux_kernel": ["linux", "kernel"],
    "openssl": ["openssl"],
    "cloud": ["aws", "azure", "gcp", "cloud"]
}

count = 0
with open(INPUT_FILE, "r", encoding="utf-8") as infile, \
     open(OUTPUT_FILE, "w", encoding="utf-8") as outfile:

    for line in infile:
        record = json.loads(line)

        # CWE IDs
        cwe_ids = []
        for weakness in record.get("weaknesses", []):
            for desc in weakness.get("description", []):
                cwe_ids.append(desc.get("value"))

        # Vulnerable CPEs
        cpes = []
        for config in record.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    cpes.append({
                        "cpe": match.get("criteria"),
                        "vulnerable": match.get("vulnerable"),
                        "versionStartIncluding": match.get("versionStartIncluding"),
                        "versionEndIncluding": match.get("versionEndIncluding"),
                        "versionStartExcluding": match.get("versionStartExcluding"),
                        "versionEndExcluding": match.get("versionEndExcluding"),
                    })

        # CVSS scores (all versions)
        metrics = record.get("metrics", {})
        cvss_v2 = metrics.get("cvssMetricV2", [{}])[0].get("cvssData", {}).get("baseScore")
        cvss_v3 = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {}).get("baseScore") or \
                   metrics.get("cvssMetricV3", [{}])[0].get("cvssData", {}).get("baseScore")
        cvss_v4 = metrics.get("cvssMetricV4", [{}])[0].get("cvssData", {}).get("baseScore")

        # Category tagging based on CPE or description
        description = record.get("description", "").lower()
        product_tags = []
        for cat, keywords in CATEGORIES.items():
            if any(k in description for k in keywords) or any(k in str(cpes).lower() for k in keywords):
                product_tags.append(cat)

        # Enriched record
        enriched = {
            "cve_id": record.get("cve_id"),
            "description": record.get("description"),
            "cvss_v2": cvss_v2,
            "cvss_v3": cvss_v3,
            "cvss_v4": cvss_v4,
            "vuln_status": record.get("vuln_status"),
            "published": record.get("published"),
            "references": record.get("references", []),
            "cwe_ids": cwe_ids,
            "cpes": cpes,
            "categories": product_tags
        }

        outfile.write(json.dumps(enriched) + "\n")
        count += 1

print(f"🎉 Enriched dataset saved! Total CVEs: {count} -> {OUTPUT_FILE}")
