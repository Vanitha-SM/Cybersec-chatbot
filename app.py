# app.py
import os
import pickle
import faiss
import streamlit as st
import numpy as np
import json
from sentence_transformers import SentenceTransformer
from dotenv import load_dotenv
import google.generativeai as genai

# ------------------------------
# Load environment variables
# ------------------------------
load_dotenv()
genai.configure(api_key=os.getenv("GOOGLE_API_KEY"))

# Pick a Gemini model (use list_models() if unsure)
MODEL_NAME = "gemini-1.5-flash"
model = genai.GenerativeModel(MODEL_NAME)

# ------------------------------
# Load FAISS index + mapping
# ------------------------------
INDEX_PATH = "data/cves_faiss.index"
MAPPING_PATH = "data/cves_id_map.pkl"
CVE_FILE = "data/cves_enriched.jsonl"  # Use enriched CVEs

# Load FAISS index
index = faiss.read_index(INDEX_PATH)

# Load ID map
with open(MAPPING_PATH, "rb") as f:
    id_map = pickle.load(f)

# Load CVEs
cves = {}
with open(CVE_FILE, "r", encoding="utf-8") as f:
    for line in f:
        entry = json.loads(line)
        cves[entry["cve_id"]] = entry

# ------------------------------
# Helper: search FAISS
# ------------------------------
def search_cves(query, top_k=5):
    """
    Returns top-k most relevant CVEs for a given query using sentence embeddings.
    """
    model_embed = SentenceTransformer("all-MiniLM-L6-v2")
    query_vec = model_embed.encode([query])
    scores, indices = index.search(np.array(query_vec).astype("float32"), top_k)

    results = []
    for idx in indices[0]:
        if idx == -1:
            continue
        cve_id = id_map[idx]
        results.append(cves[cve_id])
    return results

# ------------------------------
# Helper: query Gemini
# ------------------------------
def query_gemini(prompt):
    try:
        response = model.generate_content(prompt)
        return response.text
    except Exception as e:
        return f"Error querying Gemini API: {e}"

# ------------------------------
# Streamlit UI
# ------------------------------
st.set_page_config(page_title="CyberSec Chatbot", layout="wide")
st.title("🛡️ CyberSec CVE Chatbot (FAISS + Gemini RAG)")

query = st.text_input("🔍 Ask me about vulnerabilities:", "")

if query:
    with st.spinner("Searching CVEs..."):
        retrieved = search_cves(query, top_k=5)

    st.subheader("📂 Retrieved CVEs")
    retrieved_text = ""
    for r in retrieved:
        st.markdown(f"**{r['cve_id']}** - {r['description']}")
        retrieved_text += f"{r['cve_id']}: {r['description']}\n"

    # Generate AI answer using Gemini
    st.subheader("🤖 AI Answer")
    prompt = f"""
You are a cybersecurity assistant. The user asked: "{query}".
Here are relevant CVEs:
{retrieved_text}

Based on these, give a clear, structured explanation of the vulnerabilities, risks, and possible mitigations.
"""
    answer = query_gemini(prompt)
    st.write(answer)
