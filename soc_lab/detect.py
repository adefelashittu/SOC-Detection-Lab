"""Turn events into alerts."""

from collections import defaultdict, deque
from datetime import timedelta

from .rules import matches

BRUTE_FAILURES = 10
BRUTE_WINDOW = timedelta(minutes=10)
MANY_USERS = 5
FAILURES_BEFORE_SUCCESS = 3

# The field that best describes each kind of event, used as the alert's evidence
EVIDENCE = {
    "process_create": ("CommandLine", "Image"),
    "process_access": ("SourceImage", "TargetImage", "GrantedAccess"),
    "file_create": ("Image", "TargetFilename"),
    "registry_set": ("Image", "TargetObject", "Details"),
    "directory_access": ("SubjectUserName", "ObjectName"),
    "service_installed": ("ServiceName", "ServiceFileName"),
    "account_created": ("SubjectUserName", "TargetUserName"),
    "log_cleared": ("SubjectUserName",),
}


def _evidence(event):
    fields = EVIDENCE[event["kind"]]
    if event["kind"] == "process_create":
        return " ".join(str(event.get("CommandLine") or event.get("Image") or "").split())
    return " | ".join("%s: %s" % (name, " ".join(str(event[name]).split()))
                      for name in fields if event.get(name))


def _ancestry(event, processes):
    """Follow parent links back, for example explorer.exe > cmd.exe > mshta.exe."""
    if event["kind"] != "process_create" or not event.get("Image"):
        return ""
    chain, seen = [event["Image"], event.get("ParentImage")], set()
    guid = event.get("ParentProcessGuid")
    while guid in processes and guid not in seen:
        seen.add(guid)
        parent = processes[guid]
        chain.append(parent.get("ParentImage"))
        guid = parent.get("ParentProcessGuid")
    names = [str(image).split("\\")[-1] for image in chain if image]
    return " > ".join(reversed(names))


def detect_windows(events, rules):
    """Return one alert per rule, host and piece of evidence, with a count.

    Sysmon and the Security log both record a new process, so without this
    grouping one command would raise two alerts.
    """
    processes = {event["ProcessGuid"]: event for event in events
                 if event["kind"] == "process_create" and event.get("ProcessGuid")}
    alerts = {}
    for event in events:
        for rule in rules:
            if not matches(rule, event):
                continue
            evidence = _evidence(event)
            key = (rule["id"], event["host"], evidence.lower())
            alert = alerts.get(key)
            if alert is None:
                alert = alerts[key] = {
                    "id": rule["id"], "title": rule["title"], "level": rule["level"],
                    "attack": rule["attack"], "host": event["host"],
                    "first": event["time"], "last": event["time"], "count": 0,
                    "user": str(event.get("User") or event.get("SubjectUserName") or ""),
                    "evidence": evidence, "ancestry": "", "why": rule["why"],
                    "check": rule["check"], "false_positives": rule["false_positives"],
                }
            alert["count"] += 1
            alert["last"] = max(alert["last"], event["time"])
            alert["ancestry"] = alert["ancestry"] or _ancestry(event, processes)
    return sorted(alerts.values(), key=lambda alert: alert["first"])


def _ssh_alert(rule_id, title, level, attack, logins, evidence, why, check, false_positives):
    def show(login):
        return login["time"].strftime("%b %d %H:%M:%S")
    return {
        "id": rule_id, "title": title, "level": level, "attack": attack,
        "host": logins[0]["host"], "first": show(logins[0]), "last": show(logins[-1]),
        "count": sum(login["count"] for login in logins), "user": "",
        "evidence": evidence, "ancestry": "", "why": why, "check": check,
        "false_positives": false_positives, "_order": logins[0]["time"],
    }


def _peak(failures):
    """The most failures seen in any BRUTE_WINDOW."""
    window, running, peak = deque(), 0, 0
    for login in failures:
        window.append(login)
        running += login["count"]
        while login["time"] - window[0]["time"] > BRUTE_WINDOW:
            running -= window.popleft()["count"]
        peak = max(peak, running)
    return peak


def detect_ssh(logins):
    by_source = defaultdict(list)
    for login in logins:
        by_source[(login["host"], login["address"])].append(login)
    alerts = []
    for (_, address), source in by_source.items():
        failures = [login for login in source if not login["ok"]]
        failed = sum(login["count"] for login in failures)
        users = sorted({login["user"] for login in failures})
        peak = _peak(failures)
        if peak >= BRUTE_FAILURES:
            alerts.append(_ssh_alert(
                "SSH-001", "SSH password brute force", "medium", ["T1110.001"], failures,
                "%s: %d failed passwords, up to %d in 10 minutes, %d username(s)"
                % (address, failed, peak, len(users)),
                "Many failures in a short time from one address is automated password guessing.",
                ["Did this address ever log in? (SSH-003 or SSH-004)",
                 "Is the server meant to accept passwords from the internet?",
                 "Block the address, and prefer key-only logins"],
                "A script or backup job with an old password"))
        if len(users) >= MANY_USERS:
            sample = ", ".join(user or "(blank)" for user in users[:8])
            alerts.append(_ssh_alert(
                "SSH-002", "One address trying many usernames", "medium", ["T1110"], failures,
                "%s: %d usernames, including %s" % (address, len(users), sample),
                "A real person mistypes a password. They don't try a list of account names.",
                ["Which of these accounts really exist on the server?",
                 "Do any of those accounts have a later successful login?"],
                "A shared gateway where many real users log in from one address"))
        earlier = 0
        for login in source:
            if not login["ok"]:
                earlier += login["count"]
                continue
            who = "%s logged in from %s" % (login["user"], address)
            if earlier >= FAILURES_BEFORE_SUCCESS:
                alerts.append(_ssh_alert(
                    "SSH-003", "SSH login after repeated failures", "high",
                    ["T1110", "T1078"], [login], "%s after %d failures" % (who, earlier),
                    "This is what a successful password guess looks like.",
                    ["Ask the account owner, using another channel, if it was them",
                     "Review what the session did before closing the alert",
                     "If it can't be explained: end the session, reset the password, isolate the host"],
                    "The owner mistyped the password a few times"))
            else:
                alerts.append(_ssh_alert(
                    "SSH-004", "SSH login to review", "low", ["T1078"], [login],
                    "%s with %d earlier failure(s)" % (who, earlier),
                    "Worth a look when the same server is under attack.",
                    ["Is this address normal for the user?", "Did the session end cleanly?"],
                    "Normal logins. This rule is for context, not for paging anyone"))
            earlier = 0
    alerts.sort(key=lambda alert: alert["_order"])
    for alert in alerts:
        del alert["_order"]
    return alerts
