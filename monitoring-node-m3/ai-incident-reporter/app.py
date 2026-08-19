from flask import Flask, request, jsonify
import requests
import re
import time
from datetime import datetime, timedelta
from collections import Counter
from groq import Groq

app = Flask(__name__)

# ── CONFIG fill these in ─────────────────────────────
GROQ_API_KEY = os.getenv("GROQ_API_KEY")
SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL")

if not GROQ_API_KEY or not SLACK_WEBHOOK_URL:
    raise ValueError("GROQ_API_KEY or SLACK_WEBHOOK_URL environment variable not set!")
LOKI_URL           = "http://localhost:3100"
REPORT_DIR         = "/home/m3/ai-report/reports"  # adjust to your username
# ────────────────────────────────────────────────────────

groq_client = Groq(api_key=GROQ_API_KEY)

# Maps Grafana alertname -> Loki filter pattern used to pull matching evidence
ATTACK_PATTERNS = {
    "SQL Injection Attempt Detected": r'(?i)union[+%20]+select|or[+%20]+1=1|sleep\(|information_schema|--|/\*',
    "Brute Force Attack Detected": r'/vulnerabilities/brute/',
}

last_report_time = {}  # simple debounce: alertname -> last timestamp reported

import os
os.makedirs(REPORT_DIR, exist_ok=True)


def query_loki(query, minutes_back=5, limit=200):
    end = int(time.time() * 1e9)
    start = int((time.time() - minutes_back * 60) * 1e9)
    resp = requests.get(
        f"{LOKI_URL}/loki/api/v1/query_range",
        params={"query": query, "start": start, "end": end, "limit": limit},
        timeout=10,
    )
    resp.raise_for_status()
    data = resp.json()
    lines = []
    for stream in data.get("data", {}).get("result", []):
        for entry in stream.get("values", []):
            lines.append(entry[1])
    return lines


def extract_ip(log_line):
    match = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", log_line)
    return match.group(1) if match else None


def build_evidence(alertname):
    """Pull relevant logs and figure out the most likely attacker IP."""
    base_lines = query_loki('{job="apache_access"}', minutes_back=5)

    pattern = ATTACK_PATTERNS.get(alertname)
    if pattern:
        matching = [l for l in base_lines if re.search(pattern, l)]
    else:
        # DDoS-style: no fixed pattern, just look at overall request volume/IPs
        matching = base_lines

    ips = [extract_ip(l) for l in matching if extract_ip(l)]
    ip_counts = Counter(ips)
    top_ip = ip_counts.most_common(1)[0][0] if ip_counts else "unknown"

    sample_lines = matching[:8]  # keep the prompt small
    return top_ip, len(matching), sample_lines


def generate_ai_report(alertname, instance, top_ip, event_count, sample_lines):
    evidence_text = "\n".join(sample_lines) if sample_lines else "No raw log lines captured."

    prompt = f"""You are a security analyst. An automated monitoring system detected the following incident.

Alert type: {alertname}
Target server: {instance}
Suspected attacker IP: {top_ip}
Number of matching events in the last 5 minutes: {event_count}

Sample log evidence:
{evidence_text}

Write a concise incident report with these exact sections:
1. Attack Type - confirm what kind of attack this is
2. Attacker IP Address
3. Summary - 2-3 sentences describing what happened
4. Severity - Low / Medium / High with a one-line justification
5. Recommendations - 3 concrete, specific steps to prevent this attack type in the future

Keep the whole report under 200 words. Use plain text, no markdown symbols."""

    import time as _time
    last_error = None
    for attempt in range(3):
        try:
            response = groq_client.chat.completions.create(
                model="llama-3.3-70b-versatile",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=500,
            )
            return response.choices[0].message.content
        except Exception as e:
            last_error = e
            print(f"[!] Groq attempt {attempt+1} failed: {e}")
            _time.sleep(3)
    return f"AI report generation failed after 3 attempts: {last_error}"


def send_to_slack(report_text, alertname):
    payload = {
        "text": f"*🤖 AI Incident Report — {alertname}*\n```{report_text}```"
    }
    requests.post(SLACK_WEBHOOK_URL, json=payload, timeout=10)


def save_report(report_text, alertname):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = alertname.replace(" ", "_")
    filepath = f"{REPORT_DIR}/{safe_name}_{timestamp}.txt"
    with open(filepath, "w") as f:
        f.write(report_text)
    return filepath


@app.route("/alert", methods=["POST"])
def receive_alert():
    payload = request.json
    alerts = payload.get("alerts", [])

    for alert in alerts:
        if alert.get("status") != "firing":
            continue

        alertname = alert.get("labels", {}).get("alertname", "Unknown Attack")
        instance = alert.get("labels", {}).get("instance", "unknown")

        # Debounce: don't regenerate a report more than once every 3 minutes per alert type
        now = time.time()
        if alertname in last_report_time and now - last_report_time[alertname] < 180:
            continue
        last_report_time[alertname] = now

        top_ip, event_count, sample_lines = build_evidence(alertname)
        report_text = generate_ai_report(alertname, instance, top_ip, event_count, sample_lines)

        filepath = save_report(report_text, alertname)
        send_to_slack(report_text, alertname)
        print(f"[+] Report generated for {alertname} -> {filepath}")

    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001)
