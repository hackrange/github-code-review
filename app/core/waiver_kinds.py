"""The kinds of exception somebody can ask for, by what is stored."""

# A false positive is stored as "fp:<key>", so the noise page can count, per
# rule, how often and why people said the rule was wrong.
FALSE_POSITIVE = {
    "fp:test-or-example": "a test, fixture or example, not running code",
    "fp:not-a-secret": "the value is not a secret (placeholder, public key, checksum)",
    "fp:third-party": "code or an image another project owns",
    "fp:guarded": "a check the rule does not see already prevents it",
    "fp:not-reachable": "nothing that runs reaches it",
    "fp:rule-misread": "the rule matched the wrong thing",
    "fp:other": "another reason, given below",
}

CATEGORIES = {"": "Accepted risk",
              "not_deployed": "Not in scope: this code does not get deployed",
              **{k: "False positive: " + v for k, v in FALSE_POSITIVE.items()}}


def is_false_positive(category) -> bool:
    return str(category or "") in FALSE_POSITIVE


def label(category) -> str:
    return CATEGORIES.get(str(category or ""), "")
