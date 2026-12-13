import pytest

from analysis.model_input import condense

PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4"


class TestWhatIsBlanked:
    def test_style_contents_are_blanked_but_the_tags_kept(self):
        html = "<style media='x'>\nbody { color: red; }\n.a { b: c }\n</style><p>hi</p>"

        assert condense(html, "html").text == "<style media='x'>\n\n\n</style><p>hi</p>"

    def test_svg_path_data_is_blanked(self):
        html = '<svg onload="go()"><path fill="red" d="M10 20 L30 40 Z"/></svg>'

        assert condense(html, "html").text == (
            '<svg onload="go()"><path fill="red" d=""/></svg>'
        )

    def test_raster_image_data_uris_are_blanked(self):
        html = f'<img src="{PNG}" onerror="x()">'

        assert condense(html, "html").text == (
            '<img src="data:image/png;base64," onerror="x()">'
        )

    def test_fonts_in_scripts_are_blanked(self):
        js = 'const f = "data:font/woff2;base64,d09GMgABAAAAA";'

        assert condense(js, "js").text == 'const f = "data:font/woff2;base64,";'

    @pytest.mark.parametrize(
        "html",
        [
            # Can carry script, so the model must see it.
            '<iframe src="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="'
            ">",
            '<img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+">',
            # Not path data.
            '<path d="javascript:alert(1)"/>',
            "<script>const css = '<style>';</script>",
        ],
    )
    def test_content_that_can_carry_script_is_kept(self, html):
        assert condense(html, "html").text == html

    def test_html_only_patterns_are_not_applied_to_scripts(self):
        js = 'el.innerHTML = "<style>a{}</style>";'

        assert condense(js, "js").text == js


class TestLinesAndOffsets:
    def test_line_numbers_are_unchanged(self):
        html = "<style>\na\nb\n</style>\n<script>eval(x)</script>"
        condensed = condense(html, "html").text

        assert condensed.count("\n") == html.count("\n")
        assert condensed.split("\n")[4] == html.split("\n")[4]

    def test_offsets_map_back_to_the_original(self):
        html = f'<p>a</p><img src="{PNG}"><p>b</p>'
        condensed = condense(html, "html")

        position = condensed.text.index("<p>b")
        assert condensed.original_offset(position) == html.index("<p>b")
        assert condensed.original_offset(3) == 3

    def test_an_offset_inside_a_blanked_span_maps_to_its_end(self):
        html = "<style>\n\nx\n</style>rest"
        condensed = condense(html, "html")

        assert condensed.original_offset(len("<style>\n")) == html.index("</style>")

    def test_nothing_to_blank_returns_the_source(self):
        condensed = condense("<p>plain</p>", "html")

        assert condensed.text == "<p>plain</p>"
        assert condensed.original_offset(5) == 5
