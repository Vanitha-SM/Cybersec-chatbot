import os
import json

DATA_DIR = r"C:\Users\VanithaS\Downloads\zipfiles"  # folder with your unzipped JSON files
OUTPUT_FILE = os.path.join(DATA_DIR, "cves.jsonl")

count = 0

with open(OUTPUT_FILE, "w", encoding="utf-8") as out_file:
    for file in sorted(os.listdir(DATA_DIR)):
        if not file.endswith(".json") or not file.startswith("nvdcve-2.0-"):
            continue

        file_path = os.path.join(DATA_DIR, file)
        print(f"📂 Processing {file_path} ...")

        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        vulnerabilities = data.get("vulnerabilities", [])
        for item in vulnerabilities:
            cve_data = item.get("cve", {})
            cve_id = cve_data.get("id")
            vuln_status = cve_data.get("vulnStatus", "Unknown")

            # English description
            descriptions = cve_data.get("descriptions", [])
            description = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description")

            # CVSS
            metrics = cve_data.get("metrics", {})
            cvss = None
            if "cvssMetricV31" in metrics:
                cvss = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
            elif "cvssMetricV3" in metrics:
                cvss = metrics["cvssMetricV3"][0]["cvssData"]["baseScore"]
            elif "cvssMetricV2" in metrics:
                cvss = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

            published = cve_data.get("published")
            references = [r["url"] for r in cve_data.get("references", [])]

            record = {
                "cve_id": cve_id,
                "description": description,
                "cvss": cvss,
                "published": published,
                "vuln_status": vuln_status,
                "references": references
            }

            out_file.write(json.dumps(record) + "\n")
            count += 1

        print(f"✅ Parsed {file}: {len(vulnerabilities)} CVEs (saved so far: {count})")

print(f"🎉 Done! Saved {count} CVEs into {OUTPUT_FILE}")
