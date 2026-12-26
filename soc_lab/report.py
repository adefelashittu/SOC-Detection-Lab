"""Write alerts as a Markdown triage report."""

import json

from .rules import LEVELS


def clean(value, limit=400):
    """Make log text safe to print or put in Markdown.

    Attackers control much of what appears in a log, so control characters and
    backticks are removed before the text reaches a terminal or a report.
    """
    text = "".join(ch if ch.isprintable() else " " for ch in str(value)).replace("`", "'")
    return text if len(text) <= limit else text[:limit] + " [cut]"


def by_severity(alerts):
    return sorted(alerts, key=lambda alert: -LEVELS.index(alert["level"]))


def summary_line(alert):
    return "[%s] %s %s  %s  %s" % (
        alert["level"].upper(), alert["id"], alert["title"], alert["host"],
        clean(alert["evidence"], 110))


def markdown(alerts, sources):
    lines = ["# Triage report", ""]
    for source in sources:
        lines.append("- `%s`: %d records read, %d unreadable"
                     % (clean(source["name"]), source["total"], source["bad"]))
    counts = ["%d %s" % (sum(alert["level"] == level for alert in alerts), level)
              for level in reversed(LEVELS)]
    lines += ["", "**%d alerts**: %s" % (len(alerts), ", ".join(counts)), ""]
    if alerts:
        lines += ["## Timeline", "", "| First seen | Host | Level | Rule | ATT&CK |",
                  "|---|---|---|---|---|"]
        for alert in alerts:
            lines.append("| %s | %s | %s | %s %s | %s |" % (
                clean(alert["first"]), clean(alert["host"]), alert["level"], alert["id"],
                alert["title"], ", ".join(alert["attack"])))
        lines += ["", "## Alerts, most serious first", ""]
    for alert in by_severity(alerts):
        lines += ["### %s: %s (%s)" % (alert["id"], alert["title"], alert["level"]), "",
                  "- **Host:** %s" % clean(alert["host"])]
        if alert["user"]:
            lines.append("- **User:** `%s`" % clean(alert["user"]))
        lines.append("- **Seen:** %s to %s, %d event(s)"
                     % (clean(alert["first"]), clean(alert["last"]), alert["count"]))
        lines.append("- **Evidence:** `%s`" % clean(alert["evidence"]))
        if alert["ancestry"]:
            lines.append("- **Started by:** `%s`" % clean(alert["ancestry"]))
        lines += ["- **Why it matters:** %s" % alert["why"],
                  "- **Could be harmless if:** %s" % alert["false_positives"],
                  "- **Check next:**"]
        lines += ["  - %s" % step for step in alert["check"]] + [""]
    return "\n".join(lines).rstrip() + "\n"


def as_json(alerts, sources):
    return json.dumps({"sources": sources, "alerts": alerts}, indent=2) + "\n"
