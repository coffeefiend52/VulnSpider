import { describe, expect, it } from 'vitest';

import { highlightLines, type Segment } from './highlight';

const text = (line: Segment[]) => line.map((s) => s.text).join('');

describe('highlightLines', () => {
  it('returns one line per line of code, with the text unchanged', () => {
    const code = '<a href="x?a=1&amp;b=2">\'hi\' & bye</a>\n\n<p>';
    expect(highlightLines(code, 'html').map(text)).toEqual(code.split('\n'));
  });

  it('colours each line of a span that covers several lines', () => {
    const lines = highlightLines('var a; /* one\ntwo */ var b;', 'js');

    expect(lines[1]).toContainEqual({ className: 'hljs-comment', text: 'two */' });
    expect(lines[1]).toContainEqual({ className: 'hljs-keyword', text: 'var' });
  });

  it('highlights JavaScript inside a <script> block', () => {
    const [line] = highlightLines('<script>const x = 1;</script>', 'html');

    expect(line).toContainEqual({ className: 'hljs-keyword', text: 'const' });
    expect(line).toContainEqual({ className: 'hljs-name', text: 'script' });
  });

  it('leaves very large code plain', () => {
    const code = 'x'.repeat(500_001);
    expect(highlightLines(code, 'html')).toEqual([[{ text: code }]]);
  });
});
