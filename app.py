import sqlite3
import requests
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

DB_FILE = "scanner.db"




def init_db():

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT,
        vulnerability TEXT,
        severity TEXT
    )
    """)

    conn.commit()
    conn.close()


def scan_website(url):

    vulnerabilities = []
    score = 100

    try:

        response = requests.get(
            url,
            headers={"User-Agent": "Mozilla/5.0"},
            timeout=5
        )

        headers = {k.lower(): v for k, v in response.headers.items()}

        # CSP
        if "content-security-policy" not in headers:
            vulnerabilities.append(("Missing Content Security Policy", "Medium"))
            score -= 15

        # Clickjacking
        if "x-frame-options" not in headers:
            vulnerabilities.append(("Clickjacking Protection Missing", "Medium"))
            score -= 15

        # HSTS
        if "strict-transport-security" not in headers:
            vulnerabilities.append(("HSTS Header Missing", "Low"))
            score -= 10

        # Server disclosure
        if "server" in headers:
            vulnerabilities.append(("Server Information Disclosure", "Low"))
            score -= 5

        # XSS protection
        if "x-xss-protection" not in headers:
            vulnerabilities.append(("XSS Protection Header Missing", "Low"))
            score -= 10

        # MIME sniffing
        if "x-content-type-options" not in headers:
            vulnerabilities.append(("MIME Sniffing Protection Missing", "Low"))
            score -= 10

    except:
        vulnerabilities.append(("Website unreachable", "High"))
        score = 0

    return vulnerabilities, score


@app.route("/scan", methods=["POST"])
def scan():

    data = request.json

    if not data or "url" not in data:
        return jsonify({"error": "URL required"}), 400

    url = data["url"]

    results, score = scan_website(url)

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    for vuln, severity in results:
        cursor.execute(
            "INSERT INTO scans(url,vulnerability,severity) VALUES(?,?,?)",
            (url, vuln, severity)
        )

    conn.commit()
    conn.close()

    return jsonify({
        "url": url,
        "score": score,
        "vulnerabilities": results
    })


@app.route("/results", methods=["GET"])
def results():

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    rows = cursor.execute("SELECT * FROM scans").fetchall()

    conn.close()

    data = []

    for r in rows:
        data.append({
            "id": r[0],
            "url": r[1],
            "vulnerability": r[2],
            "severity": r[3]
        })

    return jsonify(data)



@app.route("/test")
def test():
    vulnerabilities, score = scan_website("https://google.com")
    return jsonify({
        "score": score,
        "vulnerabilities": vulnerabilities
    })



@app.route("/")
def home():

    return jsonify({
        "message": "Mini Vulnerability Scanner API Running",
        "scan_endpoint": "/scan",
        "results_endpoint": "/results"
    })



if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)
