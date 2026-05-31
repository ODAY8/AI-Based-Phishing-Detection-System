# 🛡️ AI-Based Phishing URL Detector
### Summer Workshop 2026 — SCA, KIIT University

---

## 🚀 How to Run

### Step 1 — Install Python
Make sure Python 3.8+ is installed on your computer.
Download from: https://www.python.org/downloads/

### Step 2 — Install Flask
Open terminal / command prompt and run:
```
pip install flask
```

### Step 3 — Run the App
Navigate to this folder and run:
```
python app.py
```

### Step 4 — Open in Browser
Go to: **http://127.0.0.1:5000**

---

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
