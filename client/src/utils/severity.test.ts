import { describe, expect, it } from 'vitest';

import type { ChecklistItem, Site } from '../types';

import { sortBySeverity, summarizeSite, summarizeSites } from './severity';

const EMPTY_SITE: Site = {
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

const header = (severity: Site['header_analysis'][number]['severity'], fingerprint?: string) => ({
  description: 'd',
  fingerprint,
  header: 'Content-Security-Policy',
  present: false,
  recommendation: 'r',
  severity,
  value: null,
});

describe('summarizeSite', () => {
  it('counts header and cookie issues, not just code vulnerabilities', () => {
    const summary = summarizeSite({
      ...EMPTY_SITE,
      cookie_analysis: [
        {
          issues: [
            { attribute: 'Secure', description: 'd', recommendation: 'r', severity: 'high' },
          ],
          name: 'session',
          raw: 'session=1',
        },
      ],
      header_analysis: [header('critical')],
    });

    expect(summary.worst).toBe('critical');
    expect(summary.total).toBe(2);
    expect(summary.counts).toMatchObject({ critical: 1, high: 1 });
  });

  it('reports low as the worst severity rather than treating the page as clean', () => {
    expect(summarizeSite({ ...EMPTY_SITE, header_analysis: [header('low')] }).worst).toBe('low');
  });

  it("doesn't let informational issues set the worst severity", () => {
    const summary = summarizeSite({ ...EMPTY_SITE, header_analysis: [header('info')] });

    expect(summary.worst).toBeNull();
    expect(summary.counts.info).toBe(1);
  });

  it('keeps rule hits and analysis errors out of the severity counts', () => {
    const summary = summarizeSite({
      ...EMPTY_SITE,
      code_analysis_errors: [{ message: 'timeout', source: 'app.js' }],
      prefilter_candidates: [
        {
          description: 'd',
          kind: 'dom-sink',
          line: 1,
          recommendation: 'r',
          rule_id: 'dom-innerhtml',
          severity: 'high',
          snippet: 'x',
          source: 'page',
        },
      ],
    });

    expect(summary).toMatchObject({ errors: 1, ruleHits: 1, total: 0, worst: null });
  });

  it('leaves out anything marked a false positive', () => {
    const verdicts = new Map([
      ['fp-1', { fingerprint: 'fp-1', status: 'false_positive' } as ChecklistItem],
      ['fp-2', { fingerprint: 'fp-2', status: 'confirmed' } as ChecklistItem],
    ]);
    const summary = summarizeSite(
      { ...EMPTY_SITE, header_analysis: [header('critical', 'fp-1'), header('medium', 'fp-2')] },
      verdicts,
    );

    expect(summary.worst).toBe('medium');
    expect(summary.total).toBe(1);
  });
});

describe('summarizeSites', () => {
  it('adds the pages together', () => {
    const summary = summarizeSites([
      { ...EMPTY_SITE, header_analysis: [header('low')] },
      { ...EMPTY_SITE, header_analysis: [header('high'), header('low')] },
    ]);

    expect(summary).toMatchObject({ counts: { high: 1, low: 2 }, total: 3, worst: 'high' });
  });
});

describe('sortBySeverity', () => {
  it('puts the most severe first, keeps ties in order, and items without a severity last', () => {
    const items = [
      { id: 'none', severity: null },
      { id: 'low', severity: 'low' as const },
      { id: 'critical', severity: 'critical' as const },
      { id: 'low-2', severity: 'low' as const },
    ];

    expect(sortBySeverity(items, (i) => i.severity).map((i) => i.id)).toEqual([
      'critical',
      'low',
      'low-2',
      'none',
    ]);
  });
});
