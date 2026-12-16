import { describe, expect, it } from 'vitest';

import type { ScanSummary } from '../types';

import { savedOptions, scanIdFromPath } from './scanResults';

describe('scanIdFromPath', () => {
  it.each([
    ['/scans/12', 12],
    ['/scans/12/', 12],
    ['/', null],
    ['/scans/', null],
    ['/scans/abc', null],
    ['/scans/12/extra', null],
  ])('%s -> %s', (path, expected) => {
    expect(scanIdFromPath(path)).toBe(expected);
  });
});

describe('savedOptions', () => {
  const scan = {
    base_url: 'https://example.com',
    options: { max_depth: 2, max_pages: 5, model: 'm', respect_robots: true },
  } as unknown as ScanSummary;

  it('maps the stored options onto the form', () => {
    expect(
      savedOptions({ ...scan, options: { ...scan.options, url: 'https://example.com/a' } }),
    ).toEqual({
      headers: [],
      maxDepth: 2,
      maxPages: 5,
      model: 'm',
      respectRobots: true,
      url: 'https://example.com/a',
    });
  });

  it('falls back to the site for scans saved without a start URL, and no depth limit', () => {
    const options = savedOptions({ ...scan, options: { ...scan.options, max_depth: null } });

    expect(options.url).toBe('https://example.com');
    expect(options.maxDepth).toBe('');
  });

  it('brings back custom header names, without values, to be filled in again', () => {
    const options = savedOptions({
      ...scan,
      options: { ...scan.options, header_names: ['Authorization', 7, 'X-Tenant'] },
    });

    expect(options.headers.map(({ name, value }) => ({ name, value }))).toEqual([
      { name: 'Authorization', value: '' },
      { name: 'X-Tenant', value: '' },
    ]);
  });
});
