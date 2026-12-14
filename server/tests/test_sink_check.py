"""Model claims of a markup sink are checked against the code they quote."""

import json

import pytest

from analysis import code_analysis
from analysis.sink_check import (
    drop_unsupported_redirect_claims,
    drop_unsupported_sink_claims,
    only_fixed_links,
    only_fixed_markup_sinks,
)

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


# From a PortSwigger lab page, reported by the model as a high open redirect.
EXPLOIT_LINK = (
    "<a id='exploit-link' class='button' target='_blank' "
    "href='https://exploit-0a0d00af03eea5f38004029801f4008d.exploit-server.net'>"
    "Go to exploit server</a>"
)
REDIRECT_CLAIM = {
    "description": "The href attribute of the link is set to a non-literal value "
    "('https://exploit-0a0d00af03eea5f38004029801f4008d.exploit-server.net'). This "
    "can be exploited by an attacker to redirect the user to a malicious site.",
    "recommendation": "Validate and sanitize the href attribute of the link.",
    "severity": "high",
}
HTTP_CLAIM = {
    "description": "The link uses http:// instead of https://.",
    "recommendation": "Use https://.",
    "severity": "low",
}


def _link_finding(*vulnerabilities, content=EXPLOIT_LINK):
    return {
        "content": content,
        "lines": 1,
        "type": "link",
        "vulnerabilities": list(vulnerabilities),
    }


class TestOnlyFixedLinks:
    @pytest.mark.parametrize(
        "code",
        [
            EXPLOIT_LINK,
            '<a href="/product?productId=1">View</a>',
            '<a href="mailto:a@b.c">Mail</a> <a href="#top">Top</a>',
        ],
    )
    def test_true_for_fixed_links(self, code):
        assert only_fixed_links(code)

    @pytest.mark.parametrize(
        "code",
        [
            # Script navigation, or an href set from script.
            '<a href="/x" onclick="location.href = next">Go</a>',
            "a.href = target;",
            "window.open(url);",
            # Not a fixed URL.
            '"<a href=\'" + url + "\'>"',
            '`<a href="${url}">`',
            '<a href="{{ next }}">',
            '<a href="javascript:go()">Go</a>',
            "<a href=/unquoted>Go</a>",
            # Passes a URL on: possibly a redirect on the server.
            '<a href="/redirect?url=https://evil.example">Go</a>',
            '<a href="/login?next=/admin">Log in</a>',
            # Nothing to check against.
            "<p>No links</p>",
        ],
    )
    def test_false_otherwise(self, code):
        assert not only_fixed_links(code)


class TestDropUnsupportedRedirectClaims:
    def test_drops_a_redirect_claim_on_a_fixed_link(self):
        finding = _link_finding(REDIRECT_CLAIM)

        assert drop_unsupported_redirect_claims(finding, EXPLOIT_LINK) is None

    def test_keeps_the_finding_other_claims(self):
        finding = _link_finding(REDIRECT_CLAIM, HTTP_CLAIM)

        result = drop_unsupported_redirect_claims(finding, EXPLOIT_LINK)

        assert result["vulnerabilities"] == [HTTP_CLAIM]

    def test_keeps_a_redirect_claim_on_a_link_that_passes_a_url(self):
        code = '<a href="/redirect?url=https://evil.example">Go</a>'
        finding = _link_finding(REDIRECT_CLAIM, content=code)

        assert drop_unsupported_redirect_claims(finding, code) == finding

    def test_keeps_a_markup_sink_claim_beside_a_fixed_link(self):
        code = "el.innerHTML = msg + '<a href=\"https://example.com\">x</a>';"
        claim = {
            **SINK_CLAIM,
            "description": "A non-literal value is assigned to innerHTML, which "
            "could redirect users to a malicious site.",
        }
        finding = {**_finding(claim), "content": code}

        assert drop_unsupported_redirect_claims(finding, code) == finding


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

    def test_the_portswigger_link_false_positive_is_dropped(self, monkeypatch):
        page = "<html>\n<body>\n" + EXPLOIT_LINK + "\n</body>\n</html>"

        class FakeLLM:
            def invoke(self, prompt):
                return json.dumps({"results": [_link_finding(REDIRECT_CLAIM)]})

        monkeypatch.setattr(code_analysis, "_get_ollama", lambda model: FakeLLM())

        result = code_analysis.scan_code_for_vulnerabilities(page, model="fake")

        assert result == {"results": []}

    def test_an_unlocatable_finding_is_kept(self, monkeypatch):
        # Its snippet isn't in the page, so there's nothing to check it against.
        finding = {**_finding(SINK_CLAIM), "content": "something.innerHTML = '<b>'"}

        (kept,) = self._scan(monkeypatch, finding)["results"]

        assert kept["vulnerabilities"][0]["description"] == SINK_CLAIM["description"]
