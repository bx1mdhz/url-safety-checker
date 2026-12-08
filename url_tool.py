#!/usr/bin/env python3
"""URL Safety Checker — command-line interface.

Passive checks only. Only check URLs you were sent or that you own.
Never enter credentials on a suspicious link.
"""
import argparse
import os
import sys
from pathlib import Path

import url_checker
import db as dbmod


def _print_result(result):
    print(f"\nURL:     {result['url']}")
    print(f"Host:    {result['host'] or '—'}")
    print(f"Verdict: {result['verdict']}  ({result['score']}/100)")
    print("-" * 60)
    for c in result["checks"]:
        mark = {"pass": "OK  ", "fail": "BAD ", "warn": "WARN",
                "info": "INFO"}[c["status"]]
        pts = f" ({c['points']:+d})" if c["points"] else ""
        print(f"[{mark}] {c['name']}: {c['detail']}{pts}")
    if result.get("redirect_chain"):
        print("Redirect chain:")
        for h in result["redirect_chain"]:
            print(f"  - {h.get('url')} -> "
                  f"{h.get('status') or h.get('error', 'error')}")
    print()


def _check_live(url):
    """Live check: fetch the redirect chain, then analyze offline."""
    chain = url_checker.fetch_redirect_chain(url)
    vt = url_checker.virustotal_lookup(
        url, api_key=os.environ.get("VIRUSTOTAL_API_KEY"))
    return url_checker.analyze_url(url, redirect_chain=chain, vt_result=vt)


def cmd_check(args):
    if args.demo:
        kind = "dangerous" if args.demo_dangerous else "safe"
        results = url_checker.demo_results(kind)
        for r in results:
            _print_result(r)
            dbmod.save_check(r)
        return
    if args.demo_dangerous:
        for r in url_checker.demo_results("dangerous"):
            _print_result(r)
            dbmod.save_check(r)
        return
    result = _check_live(args.url)
    _print_result(result)
    dbmod.save_check(result)


def cmd_report(args):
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
    if args.output:
        Path(args.output).write_text(md, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(md)


def cmd_history(_args):
    checks = dbmod.list_checks()
    if not checks:
        print("No checks saved yet.")
        return
    for c in checks:
        print(f"[{c['id']}] {c['verdict']:11} {c['score']:3}/100  "
              f"{c['url']}  ({c['checked_at']})")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="URL Safety Checker — passive checks before opening a link")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check", help="Check a URL (live HEAD redirect chain)")
    p.add_argument("url", nargs="?", default=None)
    p.add_argument("--demo", action="store_true",
                   help="Analyze the bundled safe demo URLs (offline)")
    p.add_argument("--demo-dangerous", action="store_true",
                   help="Analyze the bundled dangerous demo URLs (offline)")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("report", help="Markdown report of saved checks")
    p.add_argument("--output")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("history", help="List saved checks")
    p.set_defaults(func=cmd_history)

    args = parser.parse_args(argv)
    if args.cmd == "check" and not args.url and not args.demo \
            and not args.demo_dangerous:
        parser.error("check needs a URL, --demo or --demo-dangerous")
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
