"""Load detection rules and test events against them.

A rule's "match" block works like a Sigma selection: every field must match, and
a list means "any of these". A field name can carry one modifier:
  Image|endswith, CommandLine|contains, CommandLine|contains_all, CommandLine|re
Text comparison ignores case, as Windows paths and commands do.
"""

import json
import re
from pathlib import Path

LEVELS = ("low", "medium", "high", "critical")
REQUIRED = ("id", "title", "level", "attack", "event", "match", "why", "check", "false_positives")
MODIFIERS = ("equals", "contains", "contains_all", "endswith", "startswith", "re")


class RuleError(ValueError):
    pass


def _blocks(rule, name):
    value = rule.get(name, [])
    return value if isinstance(value, list) else [value]


def check_rule(rule):
    """Raise RuleError if a rule could silently fail to work."""
    missing = [key for key in REQUIRED if not rule.get(key)]
    if missing:
        raise RuleError("%s: missing %s" % (rule.get("id", "?"), ", ".join(missing)))
    if rule["level"] not in LEVELS:
        raise RuleError("%s: unknown level %s" % (rule["id"], rule["level"]))
    for technique in rule["attack"]:
        if not re.match(r"^T\d{4}(\.\d{3})?$", technique):
            raise RuleError("%s: bad ATT&CK ID %s" % (rule["id"], technique))
    for block in _blocks(rule, "match") + _blocks(rule, "exclude"):
        for field, wanted in block.items():
            modifier = field.partition("|")[2] or "equals"
            if modifier not in MODIFIERS:
                raise RuleError("%s: unknown modifier %s" % (rule["id"], modifier))
            if modifier == "re":
                for pattern in wanted if isinstance(wanted, list) else [wanted]:
                    try:
                        re.compile(pattern)
                    except re.error as error:
                        raise RuleError("%s: bad pattern: %s" % (rule["id"], error))


def load_rules(folder):
    rules, seen = [], set()
    for path in sorted(Path(folder).glob("*.json")):
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as error:
            raise RuleError("%s: not valid JSON: %s" % (path.name, error))
        for rule in loaded:
            check_rule(rule)
            if rule["id"] in seen:
                raise RuleError("%s: used twice" % rule["id"])
            seen.add(rule["id"])
            rules.append(rule)
    if not rules:
        raise RuleError("no rules found in %s" % folder)
    return rules


def _field_matches(event, field, wanted):
    name, _, modifier = field.partition("|")
    if event.get(name) is None:
        return False
    actual = str(event[name])
    choices = wanted if isinstance(wanted, list) else [wanted]
    if modifier == "re":
        return any(re.search(choice, actual, re.IGNORECASE) for choice in choices)
    actual = actual.lower()
    choices = [str(choice).lower() for choice in choices]
    if modifier == "contains_all":
        return all(choice in actual for choice in choices)
    if modifier == "contains":
        return any(choice in actual for choice in choices)
    if modifier == "endswith":
        return any(actual.endswith(choice) for choice in choices)
    if modifier == "startswith":
        return any(actual.startswith(choice) for choice in choices)
    return actual in choices


def _any_block(event, blocks):
    return any(all(_field_matches(event, field, wanted) for field, wanted in block.items())
               for block in blocks)


def matches(rule, event):
    return (event["kind"] == rule["event"]
            and _any_block(event, _blocks(rule, "match"))
            and not _any_block(event, _blocks(rule, "exclude")))
