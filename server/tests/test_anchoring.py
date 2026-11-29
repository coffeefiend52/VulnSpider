from analysis.anchoring import SourceIndex, anchor_finding

SOURCE = """<html>
  <body>
    <form action="/login" method="post">
      <input name="user">
      <input type="password" name="pw">
    </form>
    <script>
      document.getElementById("out").innerHTML = location.hash.slice(1);
    </script>
  </body>
</html>"""


def _finding(content, lines=99):
    return {
        "content": content,
        "lines": lines,
        "type": "form",
        "vulnerabilities": [
            {"description": "d", "recommendation": "r", "severity": "high"}
        ],
    }


def _anchor(content, source=SOURCE):
    return anchor_finding(_finding(content), SourceIndex(source))


class TestLocating:
    def test_exact_quote_gets_the_real_line_number(self):
        result = _anchor('<input type="password" name="pw">')

        assert result["lines"] == 5

    def test_reindented_multiline_quote_spans_its_real_lines(self):
        quote = '<form action="/login" method="post">\n<input name="user">'

        result = _anchor(quote)

        assert result["lines"] == [3, 4]
        assert result["content"] == (
            '<form action="/login" method="post">\n  <input name="user">'
        )

    def test_partial_line_quote_is_replaced_by_the_whole_line(self):
        result = _anchor("innerHTML = location.hash.slice(1)")

        assert result["lines"] == 8
        assert result["content"] == (
            'document.getElementById("out").innerHTML = location.hash.slice(1);'
        )

    def test_quote_with_an_invented_line_still_anchors_on_a_real_one(self):
        quote = 'eval(window.name);\n<input type="password" name="pw">'

        result = _anchor(quote)

        assert result["lines"] == 5

    def test_lightly_paraphrased_line_is_matched_fuzzily(self):
        # Model dropped the semicolon and changed quote style.
        result = _anchor(
            "document.getElementById('out').innerHTML = location.hash.slice(1)"
        )

        assert result["lines"] == 8

    def test_snippet_that_isnt_in_the_source_is_left_alone(self):
        finding = _finding("fetch('/api/admin', {credentials: 'include'})", lines=4)

        result = anchor_finding(finding, SourceIndex(SOURCE))

        assert result == finding

    def test_trivial_lines_are_not_used_as_anchors(self):
        result = _anchor("}\n</div>")

        assert result["lines"] == 99


class TestMinifiedSource:
    def test_huge_match_keeps_the_model_snippet_but_gets_real_lines(self):
        bundle = "var a=1;" * 2000 + "el.innerHTML=x;" + "var b=2;" * 2000
        source = "/* header */\n" + bundle

        result = _anchor("el.innerHTML=x;", source)

        assert result["lines"] == 2
        assert result["content"] == "el.innerHTML=x;"


class TestStability:
    def test_different_quotes_of_one_issue_anchor_to_the_same_text(self):
        # Three plausible runs of the same model on the same page.
        quotes = [
            '<input type="password" name="pw">',
            '  <input type="password"   name="pw">  ',
            'type="password" name="pw"',
        ]

        contents = {_anchor(q)["content"] for q in quotes}

        assert contents == {'<input type="password" name="pw">'}
