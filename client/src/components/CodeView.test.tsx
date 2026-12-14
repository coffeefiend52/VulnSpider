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
    const { container } = renderView(site('<p>Café — 日本語</p>', []));

    expect(container.querySelector('.line-content')?.textContent).toBe('<p>Café — 日本語</p>');
  });

  it('highlights the source, keeping one numbered row per line', () => {
    const html = '<!-- a\nb -->\n<script>\nvar x = "<b>";\n</script>';
    const { container } = renderView(site(html, []));

    const rows = [...container.querySelectorAll('.line-content')].map((l) => l.textContent);
    expect(rows).toEqual(html.split('\n'));
    // The comment's colour carries onto its second line.
    expect(
      container.querySelectorAll('.line-content')[1].querySelector('.hljs-comment'),
    ).toBeTruthy();
    expect(container.querySelector('.hljs-keyword')?.textContent).toBe('var');
  });

  it('renders markup in the page as text, never as elements', () => {
    const { container } = renderView(
      site('<img src=x onerror="alert(1)"><script>alert(2)</script>', []),
    );

    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('.code-display script')).toBeNull();
    expect(container.querySelector('.line-content')?.textContent).toBe(
      '<img src=x onerror="alert(1)"><script>alert(2)</script>',
    );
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

  it('steps through the lines with findings, wrapping round', () => {
    renderView(
      site('<a>\nplain\n<b>\n<c>', [
        finding({ content: 'on one', lines: 1 }),
        finding({ content: 'on three', lines: 3 }),
      ]),
    );

    fireEvent.click(screen.getByRole('button', { name: 'Next finding' }));
    expect(screen.getByText('Line 1: 1 of 2')).toBeTruthy();
    expect(screen.getByText('on one')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Next finding' }));
    expect(screen.getByText('Line 3: 2 of 2')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Next finding' }));
    expect(screen.getByText('Line 1: 1 of 2')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Go to line 3' }));
    expect(screen.getByText('on three')).toBeTruthy();
  });

  it('renders only the rows near the view of a large page, keeping its full height', () => {
    const html = Array.from({ length: 5000 }, (_, i) => `<p>${i + 1}</p>`).join('\n');
    const { container } = renderView(site(html, [finding({ content: 'far down', lines: 4000 })]));

    const rows = container.querySelectorAll('.code-line');
    expect(rows.length).toBeLessThan(200);
    expect(rows[0].querySelector('.line-number')?.textContent).toBe('1');
    // Padding stands in for the rows not rendered: 16px + 4,9xx rows of 24px.
    const pre = container.querySelector<HTMLElement>('.code-display')!;
    expect(parseInt(pre.style.paddingBottom)).toBeGreaterThan(4900 * 24);

    // A finding far down can still be reached.
    fireEvent.click(screen.getByRole('button', { name: 'Go to line 4000' }));
    expect(screen.getByText('far down')).toBeTruthy();
  });

  it('opens a line with findings from the keyboard', () => {
    renderView(site('<a>', [finding({ content: 'keyed', lines: 1 })]));

    const line = screen.getByRole('button', { name: 'Line 1: 1 finding' });
    fireEvent.keyDown(line, { key: 'Enter' });

    expect(line.getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByText('keyed')).toBeTruthy();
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
