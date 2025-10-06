# app/embed_cves.py
import json
import os
from sentence_transformers import SentenceTransformer
import faiss
import numpy as np
import pickle

# Paths
DATA_DIR = r"C:\Users\VanithaS\Desktop\Cybersec-chatbot\data"
INPUT_FILE = os.path.join(DATA_DIR, "cves_enriched.jsonl")
INDEX_FILE = os.path.join(DATA_DIR, "cves_faiss.index")
MAPPING_FILE = os.path.join(DATA_DIR, "cves_id_map.pkl")

# Load the embeddings model (public, fast, local)
print("🚀 Loading model...")
model = SentenceTransformer("all-MiniLM-L6-v2")

# Load CVEs
print("📄 Loading CVEs...")
cves = []
with open(INPUT_FILE, "r", encoding="utf-8") as f:
    for line in f:
        cves.append(json.loads(line))

print(f"✅ Loaded {len(cves)} CVEs")

# Embed descriptions
print("🧠 Generating embeddings...")
descriptions = [cve["description"] for cve in cves]
embeddings = model.encode(descriptions, batch_size=64, show_progress_bar=True)
embeddings = np.array(embeddings).astype("float32")

# Build FAISS index
print("📚 Building FAISS index...")
dim = embeddings.shape[1]
index = faiss.IndexFlatL2(dim)
index.add(embeddings)

# Save index
faiss.write_index(index, INDEX_FILE)
print(f"💾 FAISS index saved at {INDEX_FILE}")

# Save mapping from index -> CVE
id_map = {i: cves[i]["cve_id"] for i in range(len(cves))}
with open(MAPPING_FILE, "wb") as f:
    pickle.dump(id_map, f)
print(f"💾 Mapping saved at {MAPPING_FILE}")

print("🎉 Done! Your CVEs are embedded and ready for semantic search.")

