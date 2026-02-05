# Scam Honeypot AI

An AI-powered FastAPI service to detect, log, and engage with scam messages. It supports:

- Scam detection from SMS, WhatsApp, calls, etc.
- Link, phone number, and UPI ID extraction
- Auto-reply agent to continue scam conversations
- JSON API with token authentication
- SQLite backend for storage
- Docker-ready for deployment

## 🔧 Quickstart (Docker)

```bash
git clone <repo-url>
cd scam-honeypot-ai
cp .env.example .env
docker build -t scam-api .
docker run -p 8000:8000 --env-file .env scam-api
```

Visit http://localhost:8000/docs

## 🔐 Auth
All endpoints are protected by a bearer token (`API_TOKEN` env variable).

## 🚀 Deploy to Railway
1. Push this repo to GitHub
2. Create project at https://railway.app
3. Add environment variable `API_TOKEN`