"""
Check the model's markup-sink claims against the code they quote.

The model sometimes reports an innerHTML (or insertAdjacentHTML,
document.write) XSS sink that only ever receives fixed markup, even inventing
a data flow to it ("the email field's value is used to set innerHTML" when
the value goes into a fetch body). The prompt says not to, but a small model
doesn't always listen.

So once a finding is anchored to its real source lines, each of its
vulnerabilities that is about a markup sink is checked with the same
deterministic rules the pre-filter uses: if the lines do contain markup
sinks and every one of them is given a fixed literal, the claim isn't
supported by the code and is dropped. If any sink there takes a value that
can vary, or there is no sink in the lines to check, the claim is kept.
"""

import logging
import re

from analysis.prefilter_rules import JS, MARKUP_SINK_RULES, run_rules

logger = logging.getLogger(__name__)

# A vulnerability is about a markup sink if its description names one.
_SINK_NAME = re.compile(
    r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write(?:ln)?)\b"
)
# Every markup sink in code, whatever it is given.
_SINK_SITE = re.compile(
    r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)"
    r"|\binsertAdjacentHTML\s*\("
    r"|\bdocument\.write(?:ln)?\s*\("
)


def only_fixed_markup_sinks(code: str) -> bool:
    """Whether *code* has markup sinks and every one is given a fixed literal."""
    if not _SINK_SITE.search(code):
        return False
    return not any(c.rule_id in MARKUP_SINK_RULES for c in run_rules(code, JS))


def drop_unsupported_sink_claims(finding: dict, source: str) -> dict | None:
    """Remove *finding*'s markup-sink vulnerabilities that *source* (the real
    lines it was anchored to) shows only get fixed markup. None if that
    leaves no vulnerabilities."""
    if not only_fixed_markup_sinks(source):
        return finding
    kept = [
        v for v in finding["vulnerabilities"] if not _SINK_NAME.search(v["description"])
    ]
    if len(kept) == len(finding["vulnerabilities"]):
        return finding
    logger.info(
        "Dropped %d model claim(s) of a markup sink that only gets fixed markup "
        "(lines %s)",
        len(finding["vulnerabilities"]) - len(kept),
        finding["lines"],
    )
    return {**finding, "vulnerabilities": kept} if kept else None
