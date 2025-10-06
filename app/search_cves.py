# app/search_cves.py
import os
import json
import pickle
import faiss
from sentence_transformers import SentenceTransformer
import numpy as np

# Paths
DATA_DIR = r"C:\Users\VanithaS\Desktop\Cybersec-chatbot\data"
INDEX_FILE = os.path.join(DATA_DIR, "cves_faiss.index")
MAPPING_FILE = os.path.join(DATA_DIR, "cves_id_map.pkl")
CVES_FILE = os.path.join(DATA_DIR, "cves_enriched.jsonl")

# Load FAISS index and mapping
index = faiss.read_index(INDEX_FILE)
with open(MAPPING_FILE, "rb") as f:
    id_map = pickle.load(f)

# Load CVE data
cves = {}
with open(CVES_FILE, "r", encoding="utf-8") as f:
    for line in f:
        cve = json.loads(line)
        cves[cve["cve_id"]] = cve

# Load embedding model
model = SentenceTransformer("all-MiniLM-L6-v2")

# Search function
def search_cves(query, k=5):
    q_vec = model.encode([query]).astype("float32")
    D, I = index.search(q_vec, k)
    results = []
    for idx in I[0]:
        cve_id = id_map[idx]
        results.append(cves[cve_id])
    return results

# Example usage
if __name__ == "__main__":
    query = input("Enter your CVE query: ")
    results = search_cves(query)
    for i, cve in enumerate(results, 1):
        print(f"\n{i}. {cve['cve_id']} ({cve.get('categories')})")
        print(f"   Description: {cve['description']}")
        print(f"   CVSS v3: {cve.get('cvss_v3')}, CVSS v2: {cve.get('cvss_v2')}")
        print(f"   References: {cve.get('references')}")
