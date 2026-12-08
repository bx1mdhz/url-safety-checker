#!/usr/bin/env python3
"""URL Safety Checker — passive URL checks before you open a link.

Defensive / legal only. Only check URLs you were sent or that you own.
This tool performs PASSIVE checks on a URL string and (optionally) a short
HEAD-request redirect chain. It never follows login pages, never downloads
executables, never submits credentials, and contains no exploit code.

Core function: analyze_url(url, redirect_chain=None, vt_result=None)
is fully deterministic and offline — every input is given by the caller,
so it is safe to unit-test without the internet.

Scoring: start at 100, subtract points for each problem found.
Verdict: 80-100 Safe, 50-79 Suspicious, 0-49 Dangerous.
"""
import ipaddress
import json
import re
import socket
from pathlib import Path
from urllib.parse import urlparse

import requests

MAX_REDIRECTS = 5
REQUEST_TIMEOUT = 10

# --- keyword / pattern data -------------------------------------------------

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "account", "update", "confirm", "password", "free", "urgent",
    "winner", "prize", "gift", "claim", "suspended", "locked",
    "unusual", "activity", "bank", "paypal", "crypto", "wallet",
    "invoice", "payment", "refund", "support", "helpdesk",
]

# Well-known URL shorteners — the real destination is hidden.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "mcaf.ee", "su.pr", "shorturl.at",
    "rebrand.ly", "cutt.ly", "shorte.st", "tiny.cc", "rb.gy",
    "s.id", "bl.ink", "v.gd", "tr.im", "cli.re", "qr.ae",
}

# Common brands attackers impersonate (typosquatting targets).
# Sorted tuple — deterministic iteration order for reproducible results.
BRAND_DOMAINS = (
    "alibaba.com", "amazon.com", "apple.com", "binance.com",
    "coinbase.com", "ebay.com", "facebook.com", "gmail.com",
    "google.com", "instagram.com", "linkedin.com", "microsoft.com",
    "netflix.com", "outlook.com", "paypal.com", "twitter.com",
    "whatsapp.com", "x.com", "yahoo.com", "youtube.com",
)

# Homoglyphs: lookalike characters often used to fake a brand name.
# (Cyrillic/Greek letters that look like Latin letters, and vice versa.)
HOMOGLYPH_RE = re.compile(
    r"[\u0430-\u044f\u0450-\u045f\u0400-\u042f"  # Cyrillic
    r"\u03b1-\u03c9\u0391-\u03a9"                # Greek
    r"\u0131\u0261\u028f\u026a\u028b\u026a\u026f]"  # dotless i, small caps, etc.
)

# Characters that are never in a normal brand domain.
SUSPICIOUS_CHARS_RE = re.compile(r"[_@!~`$%^*+={}\[\]|\\;\"',<>]")


def _levenshtein(a, b):
    """Small edit-distance helper (used for typosquatting detection)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (0 if ca == cb else 1)))
        prev = cur
    return prev[-1]


def _registered_domain(host):
    """Best-effort registrable domain: last two labels (e.g. example.com)."""
    labels = host.rstrip(".").split(".")
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return host


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def parse_url(url):
    """Parse a URL, adding https:// if no scheme was given.

    Returns (parsed, error). error is None on success, else a message.
    """
    url = (url or "").strip()
    if not url:
        return None, "Empty URL."
    if " " in url:
        return None, "URL contains spaces — not a valid URL."
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return None, f"Unsupported scheme: {parsed.scheme!r} (only http/https)."
    if not parsed.hostname:
        return None, "No host found in URL."
    return parsed, None


def fetch_redirect_chain(url, max_redirects=MAX_REDIRECTS,
                         timeout=REQUEST_TIMEOUT):
    """Follow a redirect chain with HEAD requests (never GET a page body).

    Returns a list of hop dicts: {"url": ..., "status": int|None,
    "error": str|None}. Stops after max_redirects hops or on error.
    Only HEAD requests are sent; nothing is downloaded.
    """
    chain = []
    current = url
    for _ in range(max_redirects + 1):
        try:
            resp = requests.head(current, allow_redirects=False,
                                 timeout=timeout,
                                 headers={"User-Agent": "url-safety-checker/1.0"})
        except requests.RequestException as exc:
            chain.append({"url": current, "status": None,
                          "error": str(exc)})
            break
        hop = {"url": current, "status": resp.status_code, "error": None}
        if resp.is_redirect and resp.headers.get("Location"):
            hop["location"] = resp.headers["Location"]
            chain.append(hop)
            current = resp.headers["Location"]
            continue
        chain.append(hop)
        break
    return chain


def virustotal_lookup(url, api_key=None):
    """VirusTotal lookup, only when an API key is provided.

    Returns {"configured": bool, "malicious": int|None,
    "suspicious": int|None, "harmless": int|None, "error": str|None}.
    The key must come from the VIRUSTOTAL_API_KEY environment variable —
    never hard-code it. Any network/API error is reported, never raised.
    """
    if not api_key:
        return {"configured": False, "malicious": None,
                "suspicious": None, "harmless": None,
                "error": "VirusTotal not configured (set VIRUSTOTAL_API_KEY)."}
    import base64
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key}, timeout=REQUEST_TIMEOUT)
    except requests.RequestException as exc:
        return {"configured": True, "malicious": None, "suspicious": None,
                "harmless": None, "error": f"VirusTotal request failed: {exc}"}
    if resp.status_code == 404:
        return {"configured": True, "malicious": None, "suspicious": None,
                "harmless": None, "error": "URL not in VirusTotal database."}
    if resp.status_code != 200:
        return {"configured": True, "malicious": None, "suspicious": None,
                "harmless": None,
                "error": f"VirusTotal returned HTTP {resp.status_code}."}
    try:
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
    except (KeyError, ValueError, TypeError):
        return {"configured": True, "malicious": None, "suspicious": None,
                "harmless": None, "error": "Unexpected VirusTotal response."}
    return {"configured": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "error": None}


def resolve_host(host):
    """Best-effort DNS resolution. Returns a list of IP strings (may be [])."""
    if _is_ip(host):
        return [host]
    try:
        _name, _aliases, ips = socket.gethostbyname_ex(host)
        return sorted(set(ips))
    except (socket.gaierror, UnicodeError):
        return []


def analyze_url(url, redirect_chain=None, vt_result=None):
    """Analyze a URL from given inputs — deterministic, no network.

    redirect_chain: list of hop dicts like fetch_redirect_chain() returns
    (None = redirect check skipped). vt_result: dict like
    virustotal_lookup() returns (None = VirusTotal not consulted).

    Returns a result dict:
    url, host, scheme, score, verdict, checks (list of dicts with
    name/status/detail/points), redirect_chain, vt_result.
    """
    parsed, error = parse_url(url)
    if error:
        return {
            "url": url, "host": "", "scheme": "", "score": 0,
            "verdict": "Dangerous",
            "checks": [{"name": "URL parsing", "status": "fail",
                        "detail": error, "points": -100}],
            "redirect_chain": redirect_chain or [],
            "vt_result": vt_result,
        }

    host = parsed.hostname
    scheme = parsed.scheme
    score = 100
    checks = []

    def add(name, status, detail, points):
        nonlocal score
        checks.append({"name": name, "status": status,
                       "detail": detail, "points": points})
        score += points

    # --- 1. HTTPS ------------------------------------------------------------
    if scheme == "https":
        add("HTTPS", "pass", "URL uses HTTPS (encrypted connection).", 0)
    else:
        add("HTTPS", "fail",
            "URL uses plain HTTP — data is not encrypted.", -15)

    # --- 2. IP address as host ------------------------------------------------
    if _is_ip(host):
        add("IP address host", "fail",
            f"Host is a raw IP address ({host}) instead of a domain name — "
            "a common phishing trick.", -20)
    else:
        add("IP address host", "pass",
            "Host is a domain name, not a raw IP address.", 0)

    # --- 3. Suspicious keywords ------------------------------------------------
    lowered = url.lower()
    found = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered]
    if found:
        add("Suspicious keywords", "fail",
            "Suspicious words in the URL: " + ", ".join(sorted(set(found)))
            + " — often used in phishing links.", -10 * len(set(found))
            if len(set(found)) <= 2 else -25)
    else:
        add("Suspicious keywords", "pass",
            "No common phishing keywords found in the URL.", 0)

    # --- 4. URL shortener -------------------------------------------------------
    reg = _registered_domain(host)
    if reg in SHORTENERS:
        add("URL shortener", "fail",
            f"{reg} is a URL shortener — the real destination is hidden.",
            -15)
    else:
        add("URL shortener", "pass",
            "Not a known URL shortener.", 0)

    # --- 5. Typosquatting / lookalike domain ----------------------------------
    typos = []
    if HOMOGLYPH_RE.search(host):
        typos.append("contains non-Latin lookalike characters (homoglyphs)")
    if SUSPICIOUS_CHARS_RE.search(host):
        typos.append("contains unusual characters for a domain name")
    if host.startswith("xn--") or ".xn--" in host:
        typos.append("uses punycode (xn--) — the real name may look different")
    # Extra subdomains: e.g. paypal.com.evil.example
    labels = host.rstrip(".").split(".")
    if len(labels) > 3:
        typos.append(f"has {len(labels)} labels (many subdomains) — "
                      "check the real domain is the last two parts")
    for brand in BRAND_DOMAINS:
        brand_name = brand.split(".")[0]
        if reg == brand:
            break
        if _levenshtein(reg.split(".")[0], brand_name) == 1:
            typos.append(f"looks like a misspelling of {brand}")
            break
        if brand_name in host.replace(".", "") and reg != brand:
            # Only for brand names of 4+ letters — short names like "x"
            # would match almost any host.
            if len(brand_name) >= 4:
                typos.append(f"contains the brand name {brand_name} but the "
                             f"real domain is {reg}")
                break
    if typos:
        add("Typosquatting / lookalike", "fail",
            "Suspicious domain signs: " + "; ".join(typos) + ".", -20)
    else:
        add("Typosquatting / lookalike", "pass",
            "No lookalike, punycode or misspelling signs detected.", 0)

    # --- 6. Excessive length / encoded tricks ---------------------------------
    if len(url) > 200:
        add("URL length", "fail",
            f"URL is very long ({len(url)} chars) — long URLs can hide "
            "the real destination.", -10)
    elif "%" in url and url.count("%") >= 5:
        add("URL length", "warn",
            "URL contains many percent-encoded characters.", -5)
    else:
        add("URL length", "pass", "URL length looks normal.", 0)

    # --- 7. @ sign trick --------------------------------------------------------
    if "@" in parsed.netloc:
        add("'@' trick", "fail",
            "URL contains '@' — everything before it is ignored by the "
            "browser, so the real host is after the '@'.", -20)
    else:
        add("'@' trick", "pass", "No '@' trick in the URL.", 0)

    # --- 8. Redirect chain -------------------------------------------------------
    if redirect_chain is None:
        add("Redirect chain", "info",
            "Redirect chain not checked (offline analysis).", 0)
    else:
        hops = len(redirect_chain)
        if hops == 0:
            add("Redirect chain", "info", "No redirect data returned.", 0)
        elif hops == 1 and redirect_chain[0].get("status") in (200, 204, 301, 302, 303, 307, 308):
            add("Redirect chain", "pass",
                f"1 hop, final status {redirect_chain[0].get('status')}.", 0)
        else:
            final = redirect_chain[-1]
            detail = " → ".join(
                f"{h.get('url', '?')} ({h.get('status') or 'error'})"
                for h in redirect_chain)
            if hops > MAX_REDIRECTS:
                add("Redirect chain", "fail",
                    f"Too many redirects ({hops} hops, max {MAX_REDIRECTS}): "
                    f"{detail}", -20)
            elif final.get("error"):
                add("Redirect chain", "warn",
                    f"Redirect chain could not be completed: "
                    f"{final.get('error')}", -5)
            elif _registered_domain(urlparse(redirect_chain[-1]["url"]).hostname or "") != reg:
                final_host = urlparse(redirect_chain[-1]["url"]).hostname
                if reg in SHORTENERS:
                    # Expected: a shortener always lands on another domain.
                    add("Redirect chain", "warn",
                        f"Shortener hid the real destination "
                        f"({final_host}).", -5)
                else:
                    add("Redirect chain", "fail",
                        "Redirects end on a different domain "
                        f"({final_host}) than "
                        f"the link you clicked ({host}).", -20)
            else:
                add("Redirect chain", "warn",
                    f"{hops} redirects: {detail}", -5 * (hops - 1))

    # --- 9. VirusTotal ------------------------------------------------------------
    if vt_result is None:
        add("VirusTotal", "info",
            "VirusTotal not consulted (no API key configured).", 0)
    elif not vt_result.get("configured"):
        add("VirusTotal", "info",
            "VirusTotal not configured (set VIRUSTOTAL_API_KEY).", 0)
    elif vt_result.get("error"):
        add("VirusTotal", "warn",
            f"VirusTotal lookup failed: {vt_result['error']}", 0)
    else:
        mal = vt_result.get("malicious") or 0
        susp = vt_result.get("suspicious") or 0
        if mal > 0:
            add("VirusTotal", "fail",
                f"VirusTotal: {mal} engine(s) flag this URL as malicious.",
                -30)
        elif susp > 0:
            add("VirusTotal", "warn",
                f"VirusTotal: {susp} engine(s) flag this URL as suspicious.",
                -15)
        else:
            add("VirusTotal", "pass",
                f"VirusTotal: 0 engines flag this URL "
                f"({vt_result.get('harmless', 0)} harmless).", 0)

    score = max(0, min(100, score))
    if score >= 80:
        verdict = "Safe"
    elif score >= 50:
        verdict = "Suspicious"
    else:
        verdict = "Dangerous"

    return {
        "url": url, "host": host, "scheme": scheme,
        "score": score, "verdict": verdict,
        "checks": checks,
        "redirect_chain": redirect_chain or [],
        "vt_result": vt_result,
    }


def render_report_markdown(result, source_name="URL Safety Checker"):
    lines = ["# URL Safety Checker — Report", "",
             f"- **Source:** {source_name}",
             f"- **URL:** {result['url']}",
             f"- **Host:** {result['host'] or '—'}",
             f"- **Verdict:** {result['verdict']} ({result['score']}/100)",
             "",
             "| Check | Status | Detail | Points |",
             "|---|---|---|---|"]
    for c in result["checks"]:
        lines.append(f"| {c['name']} | {c['status']} | {c['detail']} | "
                     f"{c['points']} |")
    if result.get("redirect_chain"):
        lines += ["", "## Redirect chain", ""]
        for h in result["redirect_chain"]:
            lines.append(f"- {h.get('url')} — "
                         f"{h.get('status') or h.get('error', 'error')}")
    lines += ["",
              "## Advice",
              "- Never enter passwords or payment details on a link marked "
              "Suspicious or Dangerous.",
              "- If a message pressures you (urgent, free prize, locked "
              "account), check the sender through a different channel.",
              "- When in doubt, type the real website address yourself "
              "instead of clicking the link.",
              "",
              "BY: KADIM Mohamed"]
    return "\n".join(lines) + "\n"


def load_demo_data():
    """Load bundled sample URLs with their expected offline analysis inputs."""
    path = Path(__file__).parent / "demo_data" / "sample_urls.json"
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def demo_results(kind="safe"):
    """Analyze the bundled demo URLs of one kind ('safe'/'suspicious'/'dangerous').

    Fully offline: uses the redirect chains stored in sample_urls.json.
    """
    data = load_demo_data()
    results = []
    for item in data["samples"]:
        if item["kind"] != kind:
            continue
        results.append(analyze_url(
            item["url"],
            redirect_chain=item.get("redirect_chain"),
            vt_result=item.get("vt_result")))
    return results


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="URL Safety Checker demo")
    parser.add_argument("--demo", action="store_true",
                        help="Analyze bundled safe demo URLs (offline)")
    parser.add_argument("--demo-dangerous", action="store_true",
                        help="Analyze bundled dangerous demo URLs (offline)")
    args = parser.parse_args()
    kinds = []
    if args.demo:
        kinds.append("safe")
    if args.demo_dangerous:
        kinds.append("dangerous")
    if not kinds:
        kinds = ["safe", "suspicious", "dangerous"]
    for kind in kinds:
        for r in demo_results(kind):
            print(f"[{r['verdict']:11}] {r['score']:3}/100  {r['url']}")
