import joblib
from src.priority_engine import PriorityEngine

# Test Model Loading
try:
    model = joblib.load('models/spam_model.pkl')
    vectorizer = joblib.load('models/tfidf_vectorizer.pkl')
    print("Model & Vectorizer loaded successfully.")
except Exception as e:
    print(f"Model load failed: {e}")

# Test Priority Engine
engine = PriorityEngine()
subject = "Project deadline this Friday"
test_text = "Please submit your work by next Friday at 3 PM."
analysis = engine.process_email(subject, test_text, "manager@company.com")

if analysis["is_priority"] and analysis["extracted_dates"]:
    print(f"NLP Logic working. Detected Date: {analysis['extracted_dates']}")
else:
    print("NLP Logic failed to detect priority/dates.")
