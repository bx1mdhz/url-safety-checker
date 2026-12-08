#!/usr/bin/env python3
"""URL Safety Checker v1 — Flask web UI.

Passive checks only. Only check URLs you were sent or that you own.
Never enter credentials on a suspicious link.
"""
import os
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

import url_checker
import db as dbmod

app = Flask(__name__)
app.secret_key = "url-safety-checker-local-only-change-me"

BASE = Path(__file__).parent


def _check_live(url):
    chain = url_checker.fetch_redirect_chain(url)
    vt = url_checker.virustotal_lookup(
        url, api_key=os.environ.get("VIRUSTOTAL_API_KEY"))
    return url_checker.analyze_url(url, redirect_chain=chain, vt_result=vt)


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", result=None,
                           history=dbmod.list_checks(limit=20),
                           stats=dbmod.stats(), message=None)


@app.route("/check", methods=["POST"])
def check():
    url = request.form.get("url", "").strip()
    if not url:
        return redirect(url_for("index"))
    result = _check_live(url)
    dbmod.save_check(result)
    return render_template("index.html", result=result,
                           history=dbmod.list_checks(limit=20),
                           stats=dbmod.stats(), message=None)


@app.route("/demo/<kind>", methods=["GET"])
def demo(kind):
    if kind not in ("safe", "suspicious", "dangerous"):
        return "Unknown demo kind.", 404
    results = url_checker.demo_results(kind)
    for r in results:
        dbmod.save_check(r)
    result = results[0] if results else None
    return render_template(
        "index.html", result=result, demo_results=results,
        history=dbmod.list_checks(limit=20), stats=dbmod.stats(),
        message=f"Demo ({kind}): {len(results)} bundled URLs analyzed "
                f"offline — no internet used.")


@app.route("/report", methods=["GET"])
def report():
    checks = dbmod.list_checks()
    lines = ["# URL Safety Checker — Report", "",
             f"- **Checks saved:** {len(checks)}", "",
             "| URL | Host | Score | Verdict | Checked at |",
             "|---|---|---|---|---|"]
    for c in checks:
        lines.append(f"| {c['url']} | {c['host']} | {c['score']}/100 | "
                     f"{c['verdict']} | {c['checked_at']} |")
    lines += ["",
              "## Advice",
              "- Never enter passwords or payment details on a link marked "
              "Suspicious or Dangerous.",
              "- When in doubt, type the real website address yourself "
              "instead of clicking the link.",
              "",
              "BY: KADIM Mohamed"]
    md = "\n".join(lines) + "\n"
    return md, 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": "attachment; filename=url-safety-report.md",
    }


if __name__ == "__main__":
    print("URL Safety Checker v1 — http://127.0.0.1:3131")
    print("Passive checks only: only check URLs you were sent or own.")
    app.run(host="127.0.0.1", port=3131, debug=False)
