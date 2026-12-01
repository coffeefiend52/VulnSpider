import { MantineProvider } from '@mantine/core';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { CodeFinding, Site } from '../types';

import { CodeView } from './CodeView';

/** Base64 of the UTF-8 bytes, as the server encodes html_content. */
function encode(text: string) {
  return btoa(String.fromCharCode(...new TextEncoder().encode(text)));
}

function finding(overrides: Partial<CodeFinding>): CodeFinding {
  return {
    content: 'x',
    lines: 1,
    source: 'page',
    type: 'script:internal',
    vulnerabilities: [],
    ...overrides,
  };
}

function site(html: string, code_analysis: CodeFinding[]): Site {
  return {
    code_analysis,
    code_analysis_errors: [],
    cookie_analysis: [],
    header_analysis: [],
    html_content: encode(html),
    links: [],
    path: '/',
    prefilter_candidates: [],
    response_headers: [],
    truncated_sources: [],
  };
}

function renderView(s: Site) {
  return render(
    <MantineProvider>
      <CodeView site={s} />
    </MantineProvider>,
  );
}

describe('CodeView', () => {
  it('shows non-ASCII page content as written', () => {
    renderView(site('<p>Café — 日本語</p>', []));

    expect(screen.getByText('<p>Café — 日本語</p>')).toBeTruthy();
  });

  it("highlights only the page's own findings, not script line numbers", () => {
    const { container } = renderView(
      site('<html>\n<script>eval(a)</script>\n</html>', [
        finding({ content: 'eval(a)', lines: 2 }),
        finding({ content: 'eval(b)', lines: 3, source: '/app.js' }),
      ]),
    );

    const highlighted = [...container.querySelectorAll('.code-line.has-finding')].map(
      (line) => line.querySelector('.line-number')?.textContent,
    );
    expect(highlighted).toEqual(['2']);
    expect(screen.getByText(/1 finding in linked scripts is listed/)).toBeTruthy();
  });

  it('shows every finding on a clicked line', () => {
    const { container } = renderView(
      site('<a onclick="eval(x)">', [
        finding({ content: 'first', type: 'link' }),
        finding({ content: 'second', type: 'script:in-element' }),
      ]),
    );

    fireEvent.click(container.querySelector('.code-line.has-finding')!);

    expect(screen.getByText('link')).toBeTruthy();
    expect(screen.getByText('script:in-element')).toBeTruthy();
  });
});
