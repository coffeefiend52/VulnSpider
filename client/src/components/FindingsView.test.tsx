import { MantineProvider } from '@mantine/core';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { CodeFinding, Site } from '../types';

import { FindingsView } from './FindingsView';

const SITE: Site = {
  code_analysis: [],
  code_analysis_errors: [],
  cookie_analysis: [],
  header_analysis: [],
  html_content: '',
  links: [],
  path: '/',
  prefilter_candidates: [],
  response_headers: [],
  truncated_sources: [],
};

const finding = (overrides: Partial<CodeFinding>): CodeFinding => ({
  content: 'x',
  lines: 1,
  source: 'page',
  type: 'comment',
  vulnerabilities: [],
  ...overrides,
});

function renderView(site: Site) {
  render(
    <MantineProvider>
      <FindingsView site={site} />
    </MantineProvider>,
  );
}

describe('FindingsView', () => {
  it('lists issues from every check together, most severe first', () => {
    renderView({
      ...SITE,
      code_analysis: [
        finding({
          vulnerabilities: [
            { description: 'Leaks a key', recommendation: 'r', severity: 'medium' },
          ],
        }),
      ],
      header_analysis: [
        {
          description: 'No CSP',
          header: 'Content-Security-Policy',
          present: false,
          recommendation: 'r',
          severity: 'critical',
          value: null,
        },
      ],
    });

    const panel = screen.getByRole('tabpanel');
    const text = panel.textContent ?? '';
    expect(text.indexOf('Content-Security-Policy')).toBeLessThan(text.indexOf('Leaks a key'));
    const summary = screen.getByRole('group', { name: 'Issue summary' });
    expect(within(summary).getByText('1 Critical')).toBeTruthy();
    expect(within(summary).getByText('1 Medium')).toBeTruthy();
  });

  it("doesn't claim a clean page when the model only saw part of it", () => {
    renderView({ ...SITE, code_analysis_errors: [{ message: 'timeout', source: 'app.js' }] });

    expect(screen.getByText(/No issues found in what was analysed/)).toBeTruthy();
    // Only the summary strip, beside its analysis-error count; the list itself is hedged.
    const unhedged = screen.getAllByText('No issues found');
    expect(unhedged).toHaveLength(1);
    expect(screen.getByRole('group', { name: 'Issue summary' }).contains(unhedged[0])).toBe(true);
  });

  it('points to rule hits, which it leaves out of the issues', () => {
    renderView({
      ...SITE,
      prefilter_candidates: [
        {
          description: 'd',
          kind: 'dom-sink',
          line: 1,
          recommendation: 'r',
          rule_id: 'js-eval',
          severity: 'high',
          snippet: 'eval(x)',
          source: 'page',
        },
      ],
    });

    fireEvent.click(screen.getByRole('button', { name: 'Review 1 rule hit' }));
    expect(screen.getByText('js-eval')).toBeTruthy();
  });

  it('filters the Code tab by type', () => {
    renderView({
      ...SITE,
      code_analysis: [finding({ type: 'comment' }), finding({ type: 'form' })],
    });

    fireEvent.click(screen.getByRole('tab', { name: /Code/ }));
    expect(screen.getAllByText(/comment|form/).length).toBeGreaterThanOrEqual(2);
    fireEvent.click(screen.getByText('Forms (1)'));
    expect(screen.queryByText('comment')).toBeNull();
    expect(screen.getByText('form')).toBeTruthy();
  });
});
