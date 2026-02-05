from fastapi import FastAPI, Request, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import List, Optional
import hashlib
import re
import sqlite3
import random
import os
import json
from urllib.parse import urlparse  # Add this import

# Moved regex definitions to the top so they're available in all functions
URL_REGEX = re.compile(r"https?://[^\s]+")  # More precise: stop at whitespace
PHONE_REGEX = re.compile(r"\b\d{10}\b")
UPI_REGEX = re.compile(r"\b\w{2,}@\w+\b")

app = FastAPI()
security = HTTPBearer()
API_TOKEN = os.getenv("API_TOKEN", "supersecrettoken123")

# --- Database Setup ---
conn = sqlite3.connect("scam_reports.db", check_same_thread=False)
cursor = conn.cursor()
cursor.execute('''
CREATE TABLE IF NOT EXISTS scam_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id TEXT,
    message TEXT,
    channel TEXT,
    is_scam INTEGER,
    scam_confidence REAL,
    scam_type TEXT,
    indicators TEXT,
    summary TEXT
)
''')
cursor.execute('''
CREATE TABLE IF NOT EXISTS scam_conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id TEXT,
    role TEXT,
    message TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
)
''')
conn.commit()

# --- Auth Dependency ---
def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if credentials.credentials != API_TOKEN:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

# --- Models ---
class MessageInput(BaseModel):
    sender_id: str
    message: str
    channel: str  # e.g. 'sms', 'whatsapp', 'email', 'call'
    role: Optional[str] = "scammer"  # "scammer" or "agent"

class URLIndicator(BaseModel):
    url: str
    url_hash: str
    domain: str

class PhoneNumberIndicator(BaseModel):
    number_redacted: str
    number_hash: str

class PaymentTokenIndicator(BaseModel):
    token_type: str
    redacted_display: str
    token_hash: str

class ScamAnalysisOutput(BaseModel):
    is_scam: bool
    scam_confidence: float
    scam_type: Optional[str]
    indicators: dict
    summary: str

class AutoReplyOutput(BaseModel):
    reply: str

# --- Scam detection logic (simple rule-based for now) ---
def detect_scam(message: str) -> (bool, float, str):
    keywords = ["urgent", "send money", "lottery", "click here", "verify account", "gift card"]
    for word in keywords:
        if word in message.lower():
            return True, 0.92, "phishing_payment"
    return False, 0.1, None

# --- Extractors ---
def extract_urls(text: str) -> List[URLIndicator]:
    urls = URL_REGEX.findall(text)
    result = []
    for url in urls:
        url_hash = hashlib.sha256(url.encode()).hexdigest()
        parsed = urlparse(url)
        domain = parsed.netloc
        result.append(URLIndicator(url=url, url_hash=url_hash, domain=domain))
    return result

def extract_phone_numbers(text: str) -> List[PhoneNumberIndicator]:
    matches = PHONE_REGEX.findall(text)
    indicators = []
    for num in matches:
        redacted = num[:2] + "******" + num[-2:]
        hashed = hashlib.sha256(num.encode()).hexdigest()
        indicators.append(PhoneNumberIndicator(number_redacted=redacted, number_hash=hashed))
    return indicators

def extract_upi_ids(text: str) -> List[PaymentTokenIndicator]:
    matches = UPI_REGEX.findall(text)
    result = []
    for token in matches:
        redacted = token[:2] + "****@" + token.split('@')[1]
        hashed = hashlib.sha256(token.encode()).hexdigest()
        result.append(PaymentTokenIndicator(token_type="upi", redacted_display=redacted, token_hash=hashed))
    return result

# --- Conversation Logging ---
@app.post("/conversation")
def log_conversation(data: MessageInput, credentials: HTTPAuthorizationCredentials = Depends(verify_token)):
    cursor.execute('''
        INSERT INTO scam_conversations (sender_id, role, message)
        VALUES (?, ?, ?)
    ''', (data.sender_id, data.role, data.message))
    conn.commit()
    return {"status": "message logged"}

# --- Auto Reply ---
def generate_auto_reply() -> str:
    replies = [
        "Can you explain it again? I'm a bit confused...",
        "What kind of gift cards did you say again?",
        "Sorry, I didn't catch that. Can you repeat?",
        "Do you have a link or number I should contact?",
        "Wow, this sounds serious. What do I need to do next?",
        "Wait, are you from the official office or a partner?"
    ]
    return random.choice(replies)

@app.post("/auto-reply", response_model=AutoReplyOutput)
def auto_reply(data: MessageInput, credentials: HTTPAuthorizationCredentials = Depends(verify_token)):
    cursor.execute('''
        INSERT INTO scam_conversations (sender_id, role, message)
        VALUES (?, ?, ?)
    ''', (data.sender_id, data.role, data.message))
    conn.commit()

    if data.role == "scammer":
        reply = generate_auto_reply()
        cursor.execute('''
            INSERT INTO scam_conversations (sender_id, role, message)
            VALUES (?, ?, ?)
        ''', (data.sender_id, "agent", reply))
        conn.commit()
        return {"reply": reply}
    else:
        return {"reply": "No reply needed."}

# --- Main Scam Analysis Endpoint ---
@app.post("/analyze", response_model=ScamAnalysisOutput)
def analyze_message(data: MessageInput, credentials: HTTPAuthorizationCredentials = Depends(verify_token)):
    try:
        is_scam, confidence, scam_type = detect_scam(data.message)
        urls = extract_urls(data.message)
        phones = extract_phone_numbers(data.message)
        upis = extract_upi_ids(data.message)

        indicators = {
            "urls": [u.dict() for u in urls],
            "phone_numbers": [p.dict() for p in phones],
            "payment_tokens": [upi.dict() for upi in upis]
        }

        summary = f"Scam type: {scam_type if scam_type else 'none detected'}. URLs: {len(urls)}, Phone numbers: {len(phones)}, UPI IDs: {len(upis)}"

        cursor.execute('''
            INSERT INTO scam_reports (sender_id, message, channel, is_scam, scam_confidence, scam_type, indicators, summary)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            data.sender_id, data.message, data.channel,
            int(is_scam), confidence, scam_type,
            json.dumps(indicators),
            summary
        ))
        conn.commit()

        return ScamAnalysisOutput(
            is_scam=is_scam,
            scam_confidence=confidence,
            scam_type=scam_type,
            indicators=indicators,
            summary=summary
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")
@app.get("/")
def read_root():
    return {
        @app.get("/analyze")
def analyze_test_fallback():
    return {
        "status": "✅ API is live",
        "message": "This endpoint expects a POST request with a JSON body and Bearer token.",
        "usage_hint": {
            "method": "POST",
            "headers": {
                "Authorization": "Bearer changeme123",
                "Content-Type": "application/json"
            },
            "body": {
                "sender_id": "scammer001",
                "message": "Click here to claim your prize!",
                "channel": "sms"
            }
        }
    }

        "status": "Scam Honeypot API is live 🚀",
        "endpoints": ["/analyze", "/auto-reply", "/conversation"]
    }
