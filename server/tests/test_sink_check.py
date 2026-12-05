"""Model claims of a markup sink are checked against the code they quote."""

import json

import pytest

from analysis import code_analysis
from analysis.sink_check import drop_unsupported_sink_claims, only_fixed_markup_sinks

# The signup script from an HTB page: the email goes into the request body,
# and innerHTML only ever gets a fixed message.
SIGNUP_SCRIPT = """const btn = document.getElementById('signup');
btn.addEventListener('click', e => {
    e.preventDefault();
    fetch('/api/register', {
        method: 'POST',
        body: JSON.stringify({
            email: document.getElementById('email').value
        }),
        headers: {
            'Content-Type': 'application/json'
        }
    })
    .then(r => r.json())
    .then(r => {
        if (r.success) {
            document.getElementById('alert').innerHTML = `
                <div class="alert alert-success">
                    Thank you for signing up to our newsletter
                </div>
            `;
        }
    });
});"""

PAGE = (
    '<html>\n<body>\n<div id="alert"></div>\n<script>\n'
    + SIGNUP_SCRIPT
    + "\n</script>\n</body>\n</html>"
)

SINK_CLAIM = {
    "description": "The value of `document.getElementById('email').value` is used "
    "to set `innerHTML`, which is a DOM XSS sink.",
    "recommendation": "Use textContent.",
    "severity": "high",
}
OTHER_CLAIM = {
    "description": "No CSRF token is sent with the registration request.",
    "recommendation": "Send a CSRF token.",
    "severity": "medium",
}


def _finding(*vulnerabilities):
    return {
        "content": SIGNUP_SCRIPT,
        "lines": 1,
        "type": "script:internal",
        "vulnerabilities": list(vulnerabilities),
    }


class TestOnlyFixedMarkupSinks:
    def test_true_when_every_sink_gets_fixed_markup(self):
        assert only_fixed_markup_sinks(SIGNUP_SCRIPT)

    @pytest.mark.parametrize(
        "code",
        [
            # One sink that can vary is enough to keep the claim.
            SIGNUP_SCRIPT + "\nel.innerHTML = r.message;",
            "el.innerHTML = `<p>${r.message}</p>`;",
            # Nothing to check against.
            "fetch('/api', {body: email});",
        ],
    )
    def test_false_otherwise(self, code):
        assert not only_fixed_markup_sinks(code)


class TestDropUnsupportedSinkClaims:
    def test_drops_a_finding_whose_only_claim_is_unsupported(self):
        assert drop_unsupported_sink_claims(_finding(SINK_CLAIM), SIGNUP_SCRIPT) is None

    def test_keeps_the_finding_other_claims(self):
        result = drop_unsupported_sink_claims(
            _finding(SINK_CLAIM, OTHER_CLAIM), SIGNUP_SCRIPT
        )

        assert result["vulnerabilities"] == [OTHER_CLAIM]

    def test_keeps_a_claim_about_a_sink_that_can_vary(self):
        code = "el.innerHTML = location.hash;"
        finding = {**_finding(SINK_CLAIM), "content": code}

        assert drop_unsupported_sink_claims(finding, code) == finding


class TestScanDropsUnsupportedSinkClaims:
    def _scan(self, monkeypatch, *findings):
        class FakeLLM:
            def invoke(self, prompt):
                return json.dumps({"results": list(findings)})

        monkeypatch.setattr(code_analysis, "_get_ollama", lambda model: FakeLLM())
        return code_analysis.scan_code_for_vulnerabilities(PAGE, model="fake")

    def test_the_htb_false_positive_is_dropped(self, monkeypatch):
        result = self._scan(monkeypatch, _finding(SINK_CLAIM))

        assert result == {"results": []}

    def test_an_unlocatable_finding_is_kept(self, monkeypatch):
        # Its snippet isn't in the page, so there's nothing to check it against.
        finding = {**_finding(SINK_CLAIM), "content": "something.innerHTML = '<b>'"}

        (kept,) = self._scan(monkeypatch, finding)["results"]

        assert kept["vulnerabilities"][0]["description"] == SINK_CLAIM["description"]
