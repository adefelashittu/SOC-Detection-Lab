"""Read log files and turn each record into a small, consistent dictionary."""

import json
import re
import zipfile
from datetime import datetime, timedelta

# (log source, event ID) -> the kind of activity it records
SYSMON_KINDS = {
    1: "process_create",
    10: "process_access",
    11: "file_create",
    13: "registry_set",
}
SECURITY_KINDS = {
    1102: "log_cleared",
    4662: "directory_access",
    4688: "process_create",
    4697: "service_installed",
    4720: "account_created",
}
SYSTEM_KINDS = {7045: "service_installed"}

# Security event 4688 names its fields differently from Sysmon event 1
ALIASES = {
    "NewProcessName": "Image",
    "ParentProcessName": "ParentImage",
    "ImagePath": "ServiceFileName",
}

SSH_LINE = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) (\S+) sshd(?:-session)?\[(\d+)\]: (.*)$")
REPEATED = re.compile(r"^message repeated (\d+) times: \[ ?(.*)\]$")
# ".*" is greedy on purpose. The attacker picks the username, so a name such as
# "root from 1.2.3.4 port 1 ssh2" must not be able to fake the source address.
SSH_LOGIN = re.compile(
    r"^(Failed|Accepted) (?:password|publickey) for (invalid user )?(.*) "
    r"from ([0-9A-Fa-f.:]+) port \d+ ssh2"
)


def windows_event(record):
    """Return one Windows record in the common format, or None if it isn't used."""
    source = str(record.get("SourceName") or record.get("Channel") or "")
    try:
        event_id = int(record.get("EventID"))
    except (TypeError, ValueError):
        return None
    if "Sysmon" in source:
        kind = SYSMON_KINDS.get(event_id)
    elif "Security-Auditing" in source or "Eventlog" in source or source == "Security":
        kind = SECURITY_KINDS.get(event_id)
    else:
        kind = SYSTEM_KINDS.get(event_id)
    if kind is None:
        return None
    event = dict(record)
    for old, new in ALIASES.items():
        if old in event and new not in event:
            event[new] = event[old]
    event["kind"] = kind
    # Sysmon also has UtcTime, but the Security log doesn't. Using the one field
    # both share keeps a timeline that mixes them in the right order.
    event["time"] = str(record.get("TimeCreated") or record.get("@timestamp")
                        or record.get("UtcTime") or "").replace("T", " ").rstrip("Z")
    event["host"] = str(record.get("Hostname") or "unknown").split(".")[0].upper()
    return event


def _json_lines(lines):
    """Yield (event or None, readable) for each non-empty line."""
    for line in lines:
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            yield None, False
            continue
        if not isinstance(record, dict):
            yield None, False
            continue
        yield windows_event(record), True


def read_windows(path):
    """Read JSON-lines events from a .json file or a .zip of them.

    Returns (events, total records, unreadable lines).
    """
    events, total, bad = [], 0, 0

    def take(lines):
        nonlocal total, bad
        for event, readable in _json_lines(lines):
            total += 1
            bad += not readable
            if event:
                events.append(event)

    if str(path).lower().endswith(".zip"):
        with zipfile.ZipFile(path) as archive:
            for name in archive.namelist():
                if name.lower().endswith(".json"):
                    with archive.open(name) as handle:
                        take(handle)
    else:
        with open(path, "rb") as handle:
            take(handle)
    events.sort(key=lambda event: event["time"])
    return events, total, bad


def read_ssh(path):
    """Read login results from an OpenSSH log.

    Returns (logins, total lines, lines that were not sshd messages).
    syslog has no year, so one is assumed and moved on if the log crosses New Year.
    """
    logins, total, bad = [], 0, 0
    year, previous = 2000, None
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            total += 1
            match = SSH_LINE.match(line.rstrip("\r\n"))
            if not match:
                bad += 1
                continue
            stamp, host, _, message = match.groups()
            try:
                when = datetime.strptime("%d %s" % (year, stamp), "%Y %b %d %H:%M:%S")
            except ValueError:
                bad += 1
                continue
            if previous and when < previous - timedelta(days=180):
                year += 1
                when = when.replace(year=year)
            previous = when
            count = 1
            repeated = REPEATED.match(message)
            if repeated:
                count, message = int(repeated.group(1)), repeated.group(2)
            login = SSH_LOGIN.match(message)
            if login:
                result, invalid, user, address = login.groups()
                logins.append({
                    "time": when, "host": host, "ok": result == "Accepted",
                    "known_user": not invalid, "user": user,
                    "address": address, "count": count,
                })
    return logins, total, bad
