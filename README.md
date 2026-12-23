# Phishing URL Detector

[![Phishing Detector CI](https://github.com/shivling-jangam/phishing-url-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/shivling-jangam/phishing-url-detector/actions/workflows/ci.yml)

A defensive SOC portfolio project. It scores URLs for traits common in phishing, stores
results in SQLite, and shows them in a Streamlit dashboard. It is rule-based and deterministic.
**URLs are analysed as text only: the tool never visits them and makes no DNS or network calls.**
Sample URLs are synthetic.

## Architecture
```text
URL text -> analyzer (signals + score) -> FastAPI (/scan) -> SQLite
                                      \-> Streamlit dashboard -> SQLite
```

## Setup (macOS)
```bash
brew install python@3.12
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
```

## Run
```bash
python -m app.cli --file sample_data/urls.txt          # command line
python -m app.cli "http://paypa1-login.example/verify"
uvicorn app.api:app --reload                            # API, docs at /docs
python -m streamlit run dashboard/app.py                # dashboard
```

## API
| Method | Path | Purpose |
|---|---|---|
| GET | /health | Liveness check |
| POST | /scan | `{"url": "...", "save": true}` |
| POST | /scan/batch | `{"urls": [...]}` (1-100 URLs) |
| GET | /scans, /scans/{id} | Stored results |
| GET | /top-hosts | Hosts ranked by highest score |

```bash
curl -s -X POST http://127.0.0.1:8000/scan -H 'Content-Type: application/json' \
  -d '{"url":"http://paypal.com.account-verify.example.top/login"}' | python -m json.tool
```

## Signals
Points are added and capped at 100. Verdicts: `low` (0-19), `suspicious` (20-49), `high_risk` (50+).

| Signal | Points | Meaning |
|---|---|---|
| dangerous_scheme | 40 | javascript:, data:, vbscript:, file: |
| brand_impersonation | 30 | Known brand name in the host, but not an official domain |
| ip_host, userinfo_in_url | 25 each | Raw IP address; `user@` before the host |
| punycode, non_ascii_host | 20 | Look-alike characters in the host |
| lookalike_characters, hidden_characters | 15 | Digits imitating letters; invisible characters |
| suspicious_tld, many_subdomains, many_hyphens, url_shortener, suspicious_keywords, nonstandard_port, embedded_url, very_long_url | 10 | Common phishing traits |
| no_https, long_url, heavy_encoding | 5 | Weak supporting signals |

Output URLs are defanged (`hxxp://example[.]com`) so they are not clickable.

## Limitations
- No reputation, WHOIS, DNS or page-content checks, so new or clean-looking phishing sites score low.
- Brand matching uses a small built-in list and whole-word tokens, so `paypalsecure.example` is missed.
- Official domains are matched by suffix without the Public Suffix List.
- Scores are heuristic weights, not trained or measured, and false positives occur on legitimate unusual URLs.
- A result is a prompt for review, never proof that a URL is malicious or safe.
- No authentication; run locally. Verified on Linux with Python 3.12, not yet on macOS.

## Future improvements
Public Suffix List parsing, optional threat-feed lookups, email header and body analysis, a labelled test set to measure precision and recall.

## 🚀 Live Dashboard

[Open Phishing URL Detector Dashboard](https://phishing-url-detector-bzc6nfy5f8vsiquapimvac.streamlit.app/)

### Dashboard Preview

![Dashboard overview](screenshots/dashboard-overview.png)

![Dashboard analysis results](screenshots/dashboard-results.png)


## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
