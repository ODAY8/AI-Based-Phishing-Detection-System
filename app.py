from flask import Flask, render_template, request, jsonify
import re
from urllib.parse import urlparse
from datetime import datetime

app = Flask(__name__)

# ─── Phishing Detection Engine ───────────────────────────────────────────────

SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.ru',
                   '.su', '.pw', '.cc', '.top', '.click', '.link']

BRAND_NAMES = ['paypal', 'amazon', 'google', 'facebook', 'apple',
               'microsoft', 'netflix', 'sbi', 'hdfc', 'icici',
               'bank', 'instagram', 'whatsapp', 'twitter']

OFFICIAL_DOMAINS = {
    'paypal': 'paypal.com', 'amazon': 'amazon.com', 'google': 'google.com',
    'facebook': 'facebook.com', 'apple': 'apple.com', 'microsoft': 'microsoft.com',
    'netflix': 'netflix.com', 'instagram': 'instagram.com',
}

SHORTENERS = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
              'is.gd', 'buff.ly', 'short.link', 'rb.gy', 'cutt.ly']

PHISHING_KEYWORDS = ['login', 'verify', 'secure', 'update', 'account',
                     'confirm', 'alert', 'suspend', 'unlock', 'password',
                     'credential', 'signin', 'banking', 'urgent', 'validate']


def analyze_url(url):
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    score = 0
    checks = []

    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        full = url.lower()
    except Exception:
        return {"error": "Invalid URL format"}

    # 1. HTTPS check
    if url.startswith('https://'):
        checks.append({"label": "HTTPS Secure", "detail": "Connection is encrypted", "status": "pass"})
    else:
        score += 20
        checks.append({"label": "No HTTPS", "detail": "Connection is NOT encrypted", "status": "fail"})

    # 2. IP address check
    if re.match(r'https?://(\d{1,3}\.){3}\d{1,3}', url):
        score += 35
        checks.append({"label": "IP Address URL", "detail": "Legitimate sites use domain names", "status": "fail"})
    else:
        checks.append({"label": "Domain Name Used", "detail": "Not an IP-based URL", "status": "pass"})

    # 3. Suspicious TLD
    has_susp_tld = any(domain.endswith(t) for t in SUSPICIOUS_TLDS)
    if has_susp_tld:
        score += 25
        checks.append({"label": "Suspicious Domain Extension", "detail": "High-risk top-level domain detected", "status": "fail"})
    else:
        checks.append({"label": "Normal Domain Extension", "detail": "No suspicious TLD found", "status": "pass"})

    # 4. Brand impersonation
    found_brand = next((b for b in BRAND_NAMES if b in full), None)
    official = OFFICIAL_DOMAINS.get(found_brand, '')
    is_official = official and (domain == official or domain == 'www.' + official)
    if found_brand and not is_official:
        score += 30
        checks.append({"label": "Brand Impersonation", "detail": f"'{found_brand}' found in suspicious domain", "status": "fail"})
    elif found_brand:
        checks.append({"label": "Official Brand Domain", "detail": "Matches the real domain", "status": "pass"})
    else:
        checks.append({"label": "No Brand Mismatch", "detail": "No impersonation detected", "status": "pass"})

    # 5. URL shortener
    if any(s in domain for s in SHORTENERS):
        score += 15
        checks.append({"label": "URL Shortener Detected", "detail": "Real destination is hidden", "status": "warn"})
    else:
        checks.append({"label": "No URL Shortening", "detail": "Destination is fully visible", "status": "pass"})

    # 6. Phishing keywords
    found_kw = [k for k in PHISHING_KEYWORDS if k in full]
    if len(found_kw) >= 2:
        score += 20
        checks.append({"label": "Multiple Phishing Keywords", "detail": f"Found: {', '.join(found_kw[:3])}", "status": "fail"})
    elif len(found_kw) == 1:
        score += 8
        checks.append({"label": "Suspicious Keyword", "detail": f"'{found_kw[0]}' found in URL", "status": "warn"})
    else:
        checks.append({"label": "No Phishing Keywords", "detail": "URL looks clean", "status": "pass"})

    # 7. Subdomain depth
    dot_count = domain.count('.')
    if dot_count > 3:
        score += 15
        checks.append({"label": "Too Many Subdomains", "detail": f"{dot_count} dots — unusual structure", "status": "fail"})
    else:
        checks.append({"label": "Normal Domain Depth", "detail": "Domain structure looks normal", "status": "pass"})

    # 8. URL length
    if len(url) > 100:
        score += 10
        checks.append({"label": "Very Long URL", "detail": f"{len(url)} characters — often used to hide intent", "status": "warn"})
    else:
        checks.append({"label": "Normal URL Length", "detail": f"{len(url)} characters", "status": "pass"})

    score = min(score, 100)

    if score >= 50:
        verdict = "danger"
        verdict_text = "Phishing Detected — Do NOT visit!"
        advice = "This URL shows multiple signs of phishing. Do NOT enter any passwords, OTPs, or personal information."
    elif score >= 20:
        verdict = "warning"
        verdict_text = "Suspicious URL — Proceed with caution"
        advice = "This URL has some suspicious characteristics. Verify independently before entering any sensitive data."
    else:
        verdict = "safe"
        verdict_text = "URL appears Safe"
        advice = "No major phishing indicators detected. Still be cautious and never share passwords on unknown sites."

    return {
        "url": url,
        "score": score,
        "verdict": verdict,
        "verdict_text": verdict_text,
        "advice": advice,
        "checks": checks,
        "scanned_at": datetime.now().strftime("%d %b %Y, %I:%M %p")
    }


# ─── Routes ──────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/scan', methods=['POST'])
def scan():
    data = request.get_json()
    url = data.get('url', '').strip()
    if not url:
        return jsonify({"error": "Please enter a URL"}), 400
    result = analyze_url(url)
    return jsonify(result)


if __name__ == '__main__':
    print("\n🛡️  Phishing Detector is running!")
    print("👉  Open your browser and go to: http://127.0.0.1:5000\n")
    app.run(debug=True)
