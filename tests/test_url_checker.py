"""Tests for URL Safety Checker v1. All deterministic, offline — no
real network calls. The redirect chain and VirusTotal result are always
passed in as data."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import url_checker  # noqa: E402
import db as dbmod  # noqa: E402


def _chain(url, status=200):
    return [{"url": url, "status": status, "error": None}]


def test_plain_https_site_scores_high():
    r = url_checker.analyze_url("https://www.example.com",
                                redirect_chain=_chain("https://www.example.com"))
    assert r["score"] >= 90
    assert r["verdict"] == "Safe"
    assert r["host"] == "www.example.com"
    assert r["scheme"] == "https"


def test_http_loses_points():
    safe = url_checker.analyze_url("https://www.example.com")
    plain = url_checker.analyze_url("http://www.example.com")
    assert plain["score"] < safe["score"]
    assert plain["score"] == safe["score"] - 15
    assert any(c["name"] == "HTTPS" and c["status"] == "fail"
               for c in plain["checks"])


def test_suspicious_keywords_flagged():
    r = url_checker.analyze_url(
        "https://shop.example.org/login?verify=1&free=1")
    names = {c["name"]: c for c in r["checks"]}
    assert names["Suspicious keywords"]["status"] == "fail"
    assert "login" in names["Suspicious keywords"]["detail"]
    assert "verify" in names["Suspicious keywords"]["detail"]
    assert r["score"] < 100


def test_lookalike_domain_flagged():
    # paypa1 (digit 1 instead of l) next to the real brand.
    r = url_checker.analyze_url("https://paypa1.com/login")
    typo = [c for c in r["checks"]
            if c["name"] == "Typosquatting / lookalike"][0]
    assert typo["status"] == "fail"
    assert "paypal" in typo["detail"].lower()


def test_punycode_flagged():
    r = url_checker.analyze_url("https://xn--pple-43d.com/login")
    typo = [c for c in r["checks"]
            if c["name"] == "Typosquatting / lookalike"][0]
    assert typo["status"] == "fail"
    assert "punycode" in typo["detail"].lower()


def test_homoglyph_flagged():
    # Cyrillic 'а' (U+0430) instead of Latin 'a' in "paypal".
    r = url_checker.analyze_url("https://pаypal.com/login")
    typo = [c for c in r["checks"]
            if c["name"] == "Typosquatting / lookalike"][0]
    assert typo["status"] == "fail"


def test_shortener_flagged():
    r = url_checker.analyze_url("https://bit.ly/3xK9mQ2")
    short = [c for c in r["checks"] if c["name"] == "URL shortener"][0]
    assert short["status"] == "fail"
    assert "bit.ly" in short["detail"]


def test_ip_host_flagged():
    r = url_checker.analyze_url("http://203.0.113.45/login")
    ip = [c for c in r["checks"] if c["name"] == "IP address host"][0]
    assert ip["status"] == "fail"
    assert r["score"] <= 65


def test_at_sign_trick_flagged():
    r = url_checker.analyze_url(
        "https://www.google.com@evil.example.net/login")
    at = [c for c in r["checks"] if c["name"] == "'@' trick"][0]
    assert at["status"] == "fail"
    assert r["host"] == "evil.example.net"


def test_many_redirects_flagged():
    chain = [{"url": f"https://hop{i}.example.net", "status": 302,
              "error": None, "location": f"https://hop{i+1}.example.net"}
             for i in range(6)]
    chain.append({"url": "https://final.example.net", "status": 200,
                  "error": None})
    r = url_checker.analyze_url("https://tinyurl.com/x",
                                redirect_chain=chain)
    red = [c for c in r["checks"] if c["name"] == "Redirect chain"][0]
    assert red["status"] == "fail"
    assert "Too many redirects" in red["detail"]


def test_redirect_to_other_domain_flagged():
    chain = [{"url": "https://shop.example.org/deal", "status": 301,
              "error": None, "location": "https://evil.example.net/steal"},
             {"url": "https://evil.example.net/steal", "status": 200,
              "error": None}]
    r = url_checker.analyze_url("https://shop.example.org/deal",
                                redirect_chain=chain)
    red = [c for c in r["checks"] if c["name"] == "Redirect chain"][0]
    assert red["status"] == "fail"
    assert "different domain" in red["detail"]


def test_dangerous_url_scores_dangerous():
    r = url_checker.analyze_url(
        "http://login-paypal-secure-verify.tk/free-gift",
        redirect_chain=_chain("http://login-paypal-secure-verify.tk/free-gift"),
        vt_result={"configured": True, "malicious": 12, "suspicious": 3,
                   "harmless": 20, "error": None})
    assert r["verdict"] == "Dangerous"
    assert r["score"] < 50


def test_virustotal_not_configured_never_fails():
    r = url_checker.analyze_url("https://www.example.com", vt_result=None)
    vt = [c for c in r["checks"] if c["name"] == "VirusTotal"][0]
    assert vt["status"] == "info"
    assert vt["points"] == 0
    assert r["verdict"] == "Safe"


def test_virustotal_malicious_drops_score():
    vt = {"configured": True, "malicious": 8, "suspicious": 0,
          "harmless": 10, "error": None}
    r = url_checker.analyze_url("https://www.example.com", vt_result=vt)
    assert r["score"] == 70
    assert r["verdict"] == "Suspicious"


def test_invalid_url_is_dangerous():
    r = url_checker.analyze_url("not a url at all")
    assert r["verdict"] == "Dangerous"
    assert r["score"] == 0


def test_missing_scheme_defaults_to_https():
    r = url_checker.analyze_url("www.example.com")
    assert r["scheme"] == "https"
    assert r["verdict"] == "Safe"


def test_demo_data_offline():
    safe = url_checker.demo_results("safe")
    danger = url_checker.demo_results("dangerous")
    assert len(safe) == 2
    assert all(r["verdict"] == "Safe" for r in safe)
    assert len(danger) == 2
    assert all(r["verdict"] == "Dangerous" for r in danger)
    susp = url_checker.demo_results("suspicious")
    assert len(susp) == 2
    assert all(r["verdict"] == "Suspicious" for r in susp)


def test_report_markdown(tmp_path):
    r = url_checker.analyze_url("https://www.example.com")
    md = url_checker.render_report_markdown(r, source_name="test")
    assert "# URL Safety Checker" in md
    assert "https://www.example.com" in md
    assert "Safe" in md
    assert "KADIM Mohamed" in md


def test_db_save_list_stats(tmp_path):
    db_path = tmp_path / "test.db"
    r = url_checker.analyze_url("https://www.example.com")
    row_id = dbmod.save_check(r, path=db_path)
    assert row_id == 1
    rows = dbmod.list_checks(path=db_path)
    assert len(rows) == 1
    assert rows[0]["verdict"] == "Safe"
    assert rows[0]["score"] == 100
    s = dbmod.stats(path=db_path)
    assert s["total"] == 1
    assert s["by_verdict"]["Safe"] == 1


def test_flask_index_and_demo(tmp_path, monkeypatch):
    import app as appmod
    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web.db")
    monkeypatch.setattr(appmod.dbmod, "DB_PATH", tmp_path / "web.db")
    appmod.app.config["TESTING"] = True
    client = appmod.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"URL Safety Checker" in resp.data
    resp = client.get("/demo/safe")
    assert resp.status_code == 200
    assert b"Safe" in resp.data
    resp = client.get("/demo/dangerous")
    assert resp.status_code == 200
    assert b"Dangerous" in resp.data
    resp = client.get("/report")
    assert resp.status_code == 200
    assert b"url-safety" in resp.data.lower() or b"URL Safety" in resp.data
