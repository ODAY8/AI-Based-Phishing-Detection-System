

## 🔍 What It Detects

| Check | Description |
|-------|-------------|
| HTTPS | Checks if connection is encrypted |
| IP Address URL | Legitimate sites don't use raw IPs |
| Suspicious TLD | Detects .tk .xyz .ru etc. |
| Brand Impersonation | PayPal, Amazon, SBI fakes |
| URL Shorteners | bit.ly, tinyurl etc. |
| Phishing Keywords | login, verify, secure, update etc. |
| Subdomain Depth | Too many dots = suspicious |
| URL Length | Very long URLs are suspicious |

---

## 📁 Project Structure
```
phishing_detector/
├── app.py              ← Main Flask application
├── requirements.txt    ← Python dependencies
├── README.md           ← This file
└── templates/
    └── index.html      ← Web interface
```

---

Built for Assignment 1 — Summer Workshop 2026
