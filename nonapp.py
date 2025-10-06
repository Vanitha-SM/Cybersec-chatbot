import os
import pickle
import faiss
import json
from sentence_transformers import SentenceTransformer
import google.generativeai as genai
from dotenv import load_dotenv

# ------------------------------
# Load environment variables
# ------------------------------
load_dotenv()
api_key = os.getenv("GOOGLE_API_KEY")

if not api_key:
    raise ValueError("GOOGLE_API_KEY not found in environment or .env file.")

# Configure the API globally
genai.configure(api_key=api_key)

# ------------------------------
# Load FAISS index + mapping + CVEs
# (Error handling omitted for brevity, assume files exist)
# ------------------------------
INDEX_PATH = "data/cves_faiss.index"
MAPPING_PATH = "data/cves_id_map.pkl"
CVE_FILE = "data/cves_enriched.jsonl"

try:
    index = faiss.read_index(INDEX_PATH)
    with open(MAPPING_PATH, "rb") as f:
        id_map = pickle.load(f)
    cves = {}
    with open(CVE_FILE, "r", encoding="utf-8") as f:
        for line in f:
            entry = json.loads(line)
            cves[entry["cve_id"]] = entry
except Exception as e:
    print(f"FATAL ERROR loading data files: {e}")
    exit()

# ------------------------------
# FAISS search helper
# ------------------------------
def search_cves(query, top_k=5):
    model_embed = SentenceTransformer("all-MiniLM-L6-v2")
    query_vec = model_embed.encode([query])
    scores, indices = index.search(query_vec.astype("float32"), top_k)

    results = []
    for idx in indices[0]:
        if idx != -1 and idx in id_map:
            cve_id = id_map[idx]
            if cve_id in cves:
                results.append(cves[cve_id])
    return results

# ------------------------------
# Gemini query helper (FINAL FIX)
# ------------------------------
# ------------------------------
# Gemini query helper (FINAL FIX - GenerativeModel approach)
# ------------------------------
def generate_gemini_response(user_question, retrieved_cves):
    retrieved_text = ""
    for r in retrieved_cves:
        retrieved_text += f"{r['cve_id']}: {r['description']}\n"

    prompt = f"""
You are a cybersecurity assistant. The user asked: "{user_question}".
Here are relevant CVEs:
{retrieved_text}

Based on these, give a clear, structured explanation of the vulnerabilities, risks, and possible mitigations.
"""
    try:
        # 1. Instantiate the model object using the globally configured API key
        model = genai.GenerativeModel(model_name='gemini-2.5-flash')
        
        # 2. Call generate_content on the model object
        response = model.generate_content(contents=prompt)
        
        return response.text
    except Exception as e:
        # Catch any new API errors (like rate limiting, invalid model, etc.)
        return f"Error querying Gemini API: {e}"
# ------------------------------
# Main loop
# ------------------------------
print("--- Cybersecurity RAG Chatbot Initialized ---")
while True:
    query = input("🔍 Ask about a vulnerability (or type 'exit'): ")
    if query.lower() in ["exit", "quit"]:
        break

    if not query.strip():
        print("Please enter a question.")
        continue

    # 1. FAISS Search
    retrieved = search_cves(query, top_k=5)

    # Display retrieved CVEs
    print("\n📂 Retrieved CVEs:")
    if retrieved:
        for i, r in enumerate(retrieved, 1):
            print(f"{i}. {r['cve_id']} - {r['description']}")
    else:
        print("No relevant CVEs found.")

    # 2. Generate Gemini answer
    print("\n🤖 Gemini Answer:")
    answer = generate_gemini_response(query, retrieved)
        
    print(answer)
    print("\n" + "="*80 + "\n")