"""Download the public attack recordings and score the rules against them."""

import hashlib
import json
import os
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .detect import detect_ssh, detect_windows
from .events import read_ssh, read_windows

MAX_BYTES = 50 * 1024 * 1024


def load_datasets(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def local_path(dataset, folder):
    return Path(folder) / (dataset["name"] + Path(dataset["url"]).suffix)


def _intact(path, dataset):
    return path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == dataset["sha256"]


def fetch_one(dataset, folder):
    """Download one recording and keep it only if its SHA-256 is the expected one."""
    path = local_path(dataset, folder)
    if _intact(path, dataset):
        return "already here"
    with urllib.request.urlopen(dataset["url"], timeout=60) as response:
        body = response.read(MAX_BYTES + 1)
    if hashlib.sha256(body).hexdigest() != dataset["sha256"]:
        raise ValueError("the file has changed since this lab was written, so it was not saved")
    part = path.with_name(path.name + ".part")
    part.write_bytes(body)
    os.replace(part, path)
    return "downloaded"


def fetch(datasets, folder):
    """Return a list of (name, outcome, succeeded)."""
    Path(folder).mkdir(parents=True, exist_ok=True)

    def run(dataset):
        try:
            return dataset["name"], fetch_one(dataset, folder), True
        except (OSError, ValueError) as error:
            return dataset["name"], str(error), False
    with ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(run, datasets))


def score(dataset, folder, rules):
    path = local_path(dataset, folder)
    if not _intact(path, dataset):
        raise FileNotFoundError("%s is missing. Run: python3 main.py fetch" % path)
    if dataset["set"] == "ssh":
        logins, total, _ = read_ssh(path)
        alerts = detect_ssh(logins)
    else:
        events, total, _ = read_windows(path)
        alerts = detect_windows(events, rules)
    found = {technique for alert in alerts for technique in alert["attack"]}
    # Some recordings begin with the researcher clearing the log. That is not
    # the attack being tested, so it earns no credit.
    others = [alert for alert in alerts if alert["id"] != "WIN-109" and alert["level"] != "low"]
    if found & set(dataset["expected"]):
        result = "detected"
    elif others:
        result = "other alert"
    else:
        result = "missed"
    return {"name": dataset["name"], "set": dataset["set"], "expected": dataset["expected"],
            "records": total, "alerts": len(alerts), "result": result,
            "rules": sorted({alert["id"] for alert in alerts})}


def results_markdown(rows):
    lines = []
    for group in ("tuning", "held-back", "ssh"):
        chosen = [row for row in rows if row["set"] == group]
        if not chosen:
            continue
        hits = sum(row["result"] == "detected" for row in chosen)
        lines += ["## %s: %d of %d detected" % (group.capitalize(), hits, len(chosen)), "",
                  "| Recording | Technique | Result | Records | Alerts | Rules that fired |",
                  "|---|---|---|---|---|---|"]
        for row in chosen:
            lines.append("| %s | %s | %s | %d | %d | %s |" % (
                row["name"], ", ".join(row["expected"]), row["result"], row["records"],
                row["alerts"], ", ".join(row["rules"]) or "none"))
        lines.append("")
    return "\n".join(lines)
