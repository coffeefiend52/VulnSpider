import hljs from 'highlight.js/lib/core';
import css from 'highlight.js/lib/languages/css';
import javascript from 'highlight.js/lib/languages/javascript';
import xml from 'highlight.js/lib/languages/xml';

// xml covers HTML, and uses javascript and css for <script> and <style>.
hljs.registerLanguage('css', css);
hljs.registerLanguage('javascript', javascript);
hljs.registerLanguage('xml', xml);

/** 'auto' picks HTML or JavaScript, for snippets that could be either. */
export type HighlightLanguage = 'auto' | 'html' | 'js';

/** A run of text with one colour; *className* is unset for plain text. */
export interface Segment {
  className?: string;
  text: string;
}

// Past this, highlighting a page would stall the browser, so it's shown plain.
const MAX_LENGTH = 500_000;

const ENTITIES: Record<string, string> = {
  '&#39;': "'",
  '&#x27;': "'",
  '&amp;': '&',
  '&gt;': '>',
  '&lt;': '<',
  '&quot;': '"',
};

function plain(code: string): Segment[][] {
  return code.split('\n').map((text) => [{ text }]);
}

function highlightHtml(code: string, language: HighlightLanguage): string {
  if (language === 'auto') return hljs.highlightAuto(code, ['xml', 'javascript']).value;
  return hljs.highlight(code, {
    ignoreIllegals: true,
    language: language === 'html' ? 'xml' : 'javascript',
  }).value;
}

/**
 * Highlights *code* and splits it into lines of coloured segments, one entry
 * per line of *code*.
 *
 * highlight.js returns HTML, but the code is from the scanned site, so it's
 * never inserted as HTML: its spans are read back into plain segments for
 * React to render as text. A span can cover several lines (a comment, a
 * <script> block), so each line gets the colours open at its start.
 */
export function highlightLines(code: string, language: HighlightLanguage): Segment[][] {
  if (code.length > MAX_LENGTH) return plain(code);
  let html: string;
  try {
    html = highlightHtml(code, language);
  } catch {
    return plain(code);
  }

  const lines: Segment[][] = [[]];
  // The class of each open span; the innermost highlight.js one colours text.
  const open: string[] = [];
  const colour = () => {
    for (let i = open.length - 1; i >= 0; i--) {
      if (open[i].startsWith('hljs-')) return open[i];
    }
    return undefined;
  };

  for (const [token, className] of html.matchAll(/<span class="([^"]*)">|<\/span>|\n|[^<\n]+|</g)) {
    if (className !== undefined) open.push(className);
    else if (token === '</span>') open.pop();
    else if (token === '\n') lines.push([]);
    else {
      const text = token.replace(/&(?:amp|lt|gt|quot|#39|#x27);/g, (e) => ENTITIES[e]);
      lines[lines.length - 1].push({ className: colour(), text });
    }
  }
  return lines;
}
