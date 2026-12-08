# URL Safety Checker v1

Check a URL you were sent **before you open it**. Passive checks only:
redirect chain (HEAD requests, max 5 hops), HTTPS, domain/IP details,
suspicious keywords, typosquatting signs (lookalike characters, extra
subdomains, punycode), URL shortener detection, and an optional
VirusTotal lookup. Score 0–100 with a clear verdict:
**Safe / Suspicious / Dangerous**. Results are stored in SQLite and
shown on a Flask dashboard, exportable as a Markdown report.

> ⚠️ **Legal warning — read this first.**
> Only check URLs **you were sent** or that **you own**. This tool only
> does passive checks — it never follows login pages, never downloads
> executables, and never submits credentials. It contains no exploit
> code. **Never enter passwords or payment details on a link marked
> Suspicious or Dangerous.** If a message pressures you (urgent, free
> prize, locked account), check the sender through a different channel,
> or type the real website address yourself instead of clicking the link.

## What it checks

| Check | What it flags |
|---|---|
| HTTPS | Plain HTTP instead of HTTPS (−15) |
| IP address host | Raw IP instead of a domain name (−20) |
| Suspicious keywords | login, verify, free, urgent, prize, gift, suspended… (−10 each, max −25) |
| URL shortener | bit.ly, tinyurl.com, t.co… — real destination hidden (−15) |
| Typosquatting / lookalike | Homoglyphs, punycode (xn--), misspelling of a known brand, many subdomains (−20) |
| URL length | Very long or heavily percent-encoded URLs (−5/−10) |
| '@' trick | `google.com@evil.com` — the real host is after the @ (−20) |
| Redirect chain | Too many hops (>5), landing on a different domain (−20) |
| VirusTotal | Only if `VIRUSTOTAL_API_KEY` is set; malicious engines −30, suspicious −15 |

Score: 100 start, **80–100 Safe**, **50–79 Suspicious**, **0–49 Dangerous**.

## Run it

```bash
cd url-safety-checker
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

Paste a URL in the form, or click **Safe demo / Suspicious demo /
Dangerous demo** — the bundled demo URLs are analyzed fully offline,
no internet used. Download the Markdown report from the dashboard.

VirusTotal is optional. To enable it, set the key in the environment
(never put it in code or a file):

```bash
export VIRUSTOTAL_API_KEY="your-key-here"
python app.py
```

Without the key the tool reports "VirusTotal not configured" and
still works fine.

## CLI

```bash
python url_tool.py check https://example.com/some-link
python url_tool.py check --demo              # bundled safe demo URLs (offline)
python url_tool.py check --demo-dangerous    # bundled dangerous demo URLs (offline)
python url_tool.py history
python url_tool.py report --output report.md
python url_checker.py --demo                 # same demo, from the core module
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (port 3131, check form, demos, history, report) |
| `url_tool.py` | Command-line interface |
| `url_checker.py` | Core checker: `analyze_url()` (deterministic, offline), `fetch_redirect_chain()` (HEAD only), `virustotal_lookup()` |
| `db.py` | SQLite checks store (`url_checks.db`) |
| `demo_data/sample_urls.json` | Bundled safe / suspicious / dangerous demo URLs with their offline inputs |
| `templates/`, `static/` | Web UI (dark theme) |
| `tests/test_url_checker.py` | Unit tests (pytest, all offline) |

## Test it

```bash
pip install -r requirements-dev.txt
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
