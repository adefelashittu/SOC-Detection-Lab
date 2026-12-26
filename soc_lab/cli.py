"""Command line for the lab."""

import argparse
import sys
import zipfile
from pathlib import Path

from . import __version__
from .detect import detect_ssh, detect_windows
from .evaluate import fetch, load_datasets, results_markdown, score
from .events import read_ssh, read_windows
from .report import as_json, by_severity, clean, markdown, summary_line
from .rules import LEVELS, RuleError, load_rules

ROOT = Path(__file__).resolve().parent.parent


def scan(args):
    rules = load_rules(ROOT / "rules")
    alerts, sources = [], []
    for name in args.files:
        path = Path(name)
        if path.suffix.lower() in (".json", ".zip"):
            events, total, bad = read_windows(path)
            found = detect_windows(events, rules)
        else:
            logins, total, bad = read_ssh(path)
            found = detect_ssh(logins)
        alerts += found
        sources.append({"name": path.name, "total": total, "bad": bad})
        print("[*] %s: %d records, %d alerts" % (clean(path.name), total, len(found)))
        if bad:
            print("[!] %d record(s) could not be read" % bad)
    wanted = LEVELS.index(args.level)
    alerts = [alert for alert in alerts if LEVELS.index(alert["level"]) >= wanted]
    for alert in by_severity(alerts):
        print(summary_line(alert))
    if args.output:
        text = as_json if args.output.lower().endswith(".json") else markdown
        Path(args.output).write_text(text(alerts, sources), encoding="utf-8")
        print("[*] Report saved: %s" % args.output)
    return 0


def fetch_command(args):
    failed = 0
    for name, outcome, succeeded in fetch(load_datasets(ROOT / "datasets.json"), args.data):
        print("[%s] %s: %s" % ("+" if succeeded else "!", name, outcome))
        failed += not succeeded
    return 1 if failed else 0


def evaluate(args):
    rules = load_rules(ROOT / "rules")
    chosen = [dataset for dataset in load_datasets(ROOT / "datasets.json")
              if args.set in ("all", dataset["set"])]
    text = results_markdown([score(dataset, args.data, rules) for dataset in chosen])
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print("[*] Results saved: %s" % args.output)
    else:
        print(text)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="main.py", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", metavar="command")
    commands.required = True
    one = commands.add_parser("scan", help="look for attacks in log files")
    one.add_argument("files", nargs="+", help="Windows events (.json or .zip) or an sshd log")
    one.add_argument("--level", choices=LEVELS, default="low", help="hide anything below this")
    one.add_argument("-o", "--output", help="save a report (.md or .json)")
    one.set_defaults(run=scan)
    two = commands.add_parser("fetch", help="download the public attack recordings")
    two.set_defaults(run=fetch_command)
    three = commands.add_parser("evaluate", help="score the rules against the recordings")
    three.add_argument("--set", choices=("all", "tuning", "held-back", "ssh"), default="all")
    three.add_argument("-o", "--output", help="save the results as Markdown")
    three.set_defaults(run=evaluate)
    for command in (two, three):
        command.add_argument("--data", default=str(ROOT / "data"), help="folder for recordings")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except (OSError, RuleError, zipfile.BadZipFile) as error:
        print("[!] %s" % error, file=sys.stderr)
        return 1
