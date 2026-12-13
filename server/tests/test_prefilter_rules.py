import pytest

from analysis.prefilter_rules import HTML, JS, RULES, run_rules

_POSITIVE = [
    ("dom-innerhtml", JS, "el.innerHTML = userInput;"),
    ("dom-innerhtml", JS, "el.outerHTML += html;"),
    ("dom-insert-adjacent-html", JS, "el.insertAdjacentHTML('beforeend', x);"),
    ("dom-document-write", JS, "document.write(payload);"),
    ("dom-location-assign", JS, "location.href = params.next;"),
    ("dom-location-assign", JS, "location.replace(url);"),
    ("dom-window-open", JS, "window.open(target);"),
    ("js-eval", JS, "eval(str);"),
    ("js-new-function", JS, "const f = new Function(body);"),
    ("js-timer-string", JS, "setTimeout('doThing()', 100);"),
    ("js-create-script", JS, 'document.createElement("script");'),
    ("js-message-listener", JS, "window.addEventListener('message', handler);"),
    ("js-sensitive-storage", JS, "localStorage.setItem('authToken', t);"),
    ("js-var-declaration", JS, "var count = 0;"),
    ("secret-aws-access-key", HTML, "key = 'AKIAIOSFODNN7EXAMPLE'"),
    ("secret-private-key", HTML, "-----BEGIN RSA PRIVATE KEY-----"),
    (
        "secret-jwt",
        HTML,
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
    ),
    ("secret-hardcoded-credential", JS, 'const apiKey = "abcd1234efgh";'),
    ("html-comment-sensitive", HTML, "<!-- TODO: remove admin password -->"),
    ("html-password-autocomplete", HTML, '<input type="password" name="pw">'),
    ("html-password-as-text", HTML, '<input name="userpass" type="text">'),
    ("html-target-blank", HTML, '<a href="/x" target="_blank">x</a>'),
    ("html-javascript-href", HTML, '<a href="javascript:doIt()">x</a>'),
    ("html-http-form-action", HTML, '<form action="http://example.com/login">'),
    (
        "html-http-script-src",
        HTML,
        '<script src="http://cdn.example.com/a.js"></script>',
    ),
    (
        "html-cdn-script-no-sri",
        HTML,
        '<script src="https://cdn.example.com/lib.js"></script>',
    ),
    ("html-inline-handler", HTML, '<img src="x" onerror="alert(1)">'),
]


@pytest.mark.parametrize("rule_id,content_type,sample", _POSITIVE)
def test_rule_fires_on_sample(rule_id, content_type, sample):
    hits = [c for c in run_rules(sample, content_type) if c.rule_id == rule_id]
    assert hits, f"{rule_id} did not match: {sample!r}"


def test_every_rule_has_a_positive_sample():
    covered = {rule_id for rule_id, _, _ in _POSITIVE}
    assert covered == {rule.id for rule in RULES}


@pytest.mark.parametrize(
    "content_type,sample,rule_id",
    [
        (JS, "el.textContent = userInput;", "dom-innerhtml"),
        (JS, "if (a == b) {}", "dom-innerhtml"),
        (JS, "location.href = '/home';", "dom-location-assign"),
        (JS, "window.open('https://example.com');", "dom-window-open"),
        (JS, "const evaluate = 1; myeval(x);", "js-eval"),
        (JS, "setTimeout(() => go(), 100);", "js-timer-string"),
        (JS, "let x = 1;", "js-var-declaration"),
        (
            HTML,
            '<input type="password" autocomplete="off">',
            "html-password-autocomplete",
        ),
        (
            HTML,
            '<a href="/x" target="_blank" rel="noopener">x</a>',
            "html-target-blank",
        ),
        (
            HTML,
            '<script src="https://cdn.example.com/lib.js" '
            'integrity="sha384-x"></script>',
            "html-cdn-script-no-sri",
        ),
        (HTML, '<script src="/app.js"></script>', "html-cdn-script-no-sri"),
        (HTML, "<p>Nothing to see here</p>", "html-inline-handler"),
    ],
)
def test_rule_does_not_fire_on_benign_input(content_type, sample, rule_id):
    hits = [c for c in run_rules(sample, content_type) if c.rule_id == rule_id]
    assert hits == []


# The value can't carry input, so the sink isn't flagged.
_STATIC_SINKS = [
    "el.innerHTML = '<b>Saved</b>';",
    'el.innerHTML = "<b>Saved</b>"',
    "el.innerHTML = '';",
    "el.outerHTML += '<li>item</li>';",
    "el.innerHTML = 'it\\'s fine';",
    "if (ok) { el.innerHTML = '<p>ok</p>' }",
    # A fixed multi-line template literal, as in a fetch callback.
    """.then(r => {
        if (r.success) {
            document.getElementById('alert').innerHTML = `
                <div class="alert alert-success">
                    Thank you for signing up to our newsletter
                </div>
            `;
        }
    });""",
    "el.innerHTML = `costs $5`;",
    "el.insertAdjacentHTML('beforeend', '<hr>');",
    "document.write('<p>hello</p>');",
    'document.writeln("<br>")',
]

# Still flagged: the value can vary.
_DYNAMIC_SINKS = [
    "el.innerHTML = userInput;",
    "el.innerHTML = '<b>' + name + '</b>';",
    "el.innerHTML = '<b>'\n    + name;",
    "el.innerHTML = `<div>${msg}</div>`;",
    "el.innerHTML = `<div>\n  ${r.message}\n</div>`;",
    "el.innerHTML = '<b>x</b>'.replace('x', location.hash);",
    "el.innerHTML = ok ? '<b>yes</b>' : input;",
    "el.innerHTML = render();",
    "el.insertAdjacentHTML('beforeend', html);",
    "el.insertAdjacentHTML(pos, '<hr>');",
    "document.write('<p>' + q + '</p>');",
    "document.write(`<p>${q}</p>`);",
]

_MARKUP_SINK_RULES = {"dom-innerhtml", "dom-insert-adjacent-html", "dom-document-write"}


@pytest.mark.parametrize("sample", _STATIC_SINKS)
def test_markup_sinks_given_a_fixed_literal_are_not_flagged(sample):
    hits = [c for c in run_rules(sample, JS) if c.rule_id in _MARKUP_SINK_RULES]
    assert hits == []


@pytest.mark.parametrize("sample", _DYNAMIC_SINKS)
def test_markup_sinks_given_a_varying_value_are_flagged(sample):
    hits = [c for c in run_rules(sample, JS) if c.rule_id in _MARKUP_SINK_RULES]
    assert len(hits) == 1


def test_a_fixed_literal_after_a_dynamic_sink_does_not_hide_it():
    content = "a.innerHTML = '<b>ok</b>';\nb.innerHTML = data;"
    (hit,) = [c for c in run_rules(content, JS) if c.rule_id == "dom-innerhtml"]
    assert hit.line == 2


def test_html_only_rules_do_not_run_on_javascript():
    js_only = run_rules('<a href="javascript:x()">', JS)
    assert all(c.rule_id != "html-javascript-href" for c in js_only)

    js_only = run_rules('<input name="pass" type="text">', JS)
    assert all(c.rule_id != "html-password-as-text" for c in js_only)


def test_candidate_reports_line_and_snippet():
    content = "line one\n  el.innerHTML = data;\nline three"
    (candidate,) = [c for c in run_rules(content, JS) if c.rule_id == "dom-innerhtml"]
    assert candidate.line == 2
    assert candidate.snippet == "el.innerHTML = data;"
    assert candidate.severity == "high"


def test_lines_are_counted_for_matches_anywhere_in_the_content():
    content = "x\nvar a;\nx\nx\nvar b;\nx\nvar c;"
    hits = [c for c in run_rules(content, JS) if c.rule_id == "js-var-declaration"]
    assert [(c.line, c.snippet) for c in hits] == [
        (2, "var a;"),
        (5, "var b;"),
        (7, "var c;"),
    ]


def test_a_comment_is_not_flagged_for_a_keyword_in_a_later_comment():
    content = "<!-- layout -->\n<p>x</p>\n<!-- TODO: fix -->"
    hits = [
        c for c in run_rules(content, HTML) if c.rule_id == "html-comment-sensitive"
    ]
    assert [(c.line, c.snippet) for c in hits] == [(3, "<!-- TODO: fix -->")]


def test_one_candidate_per_rule_per_line():
    content = "a.innerHTML = b; c.innerHTML = d;"
    hits = [c for c in run_rules(content, JS) if c.rule_id == "dom-innerhtml"]
    assert len(hits) == 1


def test_long_lines_are_truncated_in_snippet():
    content = "x" * 500 + ".innerHTML = y;"
    (candidate,) = [c for c in run_rules(content, JS) if c.rule_id == "dom-innerhtml"]
    assert len(candidate.snippet) <= 201
    assert candidate.snippet.endswith("…")


def test_severities_are_valid_levels():
    valid = {"critical", "high", "medium", "low", "info"}
    assert {rule.severity for rule in RULES} <= valid
