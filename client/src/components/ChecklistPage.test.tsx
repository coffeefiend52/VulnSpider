import { MantineProvider } from '@mantine/core';
import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { ChecklistItem } from '../types';

import { describeLocation } from '../utils/checklistLocation';
import { ChecklistPage } from './ChecklistPage';

const target = {
  base_url: 'https://ctf.example',
  created_at: '2026-01-01T00:00:00+00:00',
  id: 1,
  scan_count: 1,
};
const scan = {
  finished_at: '2026-01-01T00:00:01+00:00',
  id: 1,
  options: { max_depth: null, max_pages: 5, model: 'm', respect_robots: false },
  started_at: '2026-01-01T00:00:00+00:00',
  status: 'complete',
};
const item: ChecklistItem = {
  fingerprint: 'abc123',
  first_seen_scan_id: 1,
  in_latest_scan: 'found',
  kind: 'dom-sink',
  last_seen_scan_id: 1,
  notes: '',
  pages: ['/'],
  resource: 'page',
  scope: 'page',
  severity: 'high',
  status: 'open',
  title: 'dom-innerhtml',
};

function jsonResponse(body: unknown, ok = true, status = 200) {
  return { json: async () => body, ok, status } as unknown as Response;
}

function renderPage() {
  return render(
    <MantineProvider>
      <ChecklistPage />
    </MantineProvider>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('ChecklistPage', () => {
  it('loads the first target and shows its checklist', async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith('/targets')) return jsonResponse({ targets: [target] });
      if (url.endsWith('/scans')) return jsonResponse({ scans: [scan] });
      if (url.endsWith('/checklist')) return jsonResponse({ items: [item] });
      throw new Error(`unexpected ${url}`);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderPage();

    expect(await screen.findByText('dom-innerhtml')).toBeTruthy();
    expect(screen.getByText(/\/ · dom-sink/)).toBeTruthy();
  });

  it('opens a scan from the list of scans', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.endsWith('/targets')) return jsonResponse({ targets: [target] });
        if (url.endsWith('/scans')) return jsonResponse({ scans: [scan] });
        if (url.endsWith('/checklist')) return jsonResponse({ items: [item] });
        throw new Error(`unexpected ${url}`);
      }),
    );
    const onOpenScan = vi.fn();
    render(
      <MantineProvider>
        <ChecklistPage onOpenScan={onOpenScan} />
      </MantineProvider>,
    );

    fireEvent.click(await screen.findByRole('button', { name: /^Open scan from/ }));

    expect(onOpenScan).toHaveBeenCalledWith(1);
  });

  it('flags items the latest scan no longer found or did not recheck', async () => {
    const items = [
      item,
      { ...item, fingerprint: 'gone', in_latest_scan: 'missing', title: 'fixed-one' },
      { ...item, fingerprint: 'unseen', in_latest_scan: 'not_checked', title: 'skipped-one' },
    ];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.endsWith('/targets')) return jsonResponse({ targets: [target] });
        if (url.endsWith('/scans')) return jsonResponse({ scans: [scan] });
        return jsonResponse({ items });
      }),
    );

    renderPage();

    expect(await screen.findByText('fixed-one')).toBeTruthy();
    expect(screen.getAllByText('Not found in latest scan')).toHaveLength(1);
    expect(screen.getAllByText('Not rechecked')).toHaveLength(1);
  });

  it('puts the status back and says so when a save fails', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === 'PATCH') return jsonResponse({}, false, 500);
        if (url.endsWith('/targets')) return jsonResponse({ targets: [target] });
        if (url.endsWith('/scans')) return jsonResponse({ scans: [scan] });
        return jsonResponse({ items: [item] });
      }),
    );
    renderPage();
    const status = await screen.findByLabelText('Status for dom-innerhtml');

    fireEvent.click(status);
    fireEvent.click(await screen.findByRole('option', { name: 'Fixed' }));

    expect(await screen.findByText("Couldn't save the change (500)")).toBeTruthy();
    expect(status).toHaveValue('Open');
  });

  it('says when a note has saved', async () => {
    const patch = vi.fn(async () => jsonResponse({}));
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === 'PATCH') return patch();
        if (url.endsWith('/targets')) return jsonResponse({ targets: [target] });
        if (url.endsWith('/scans')) return jsonResponse({ scans: [scan] });
        return jsonResponse({ items: [item] });
      }),
    );
    renderPage();
    const notes = await screen.findByLabelText('Notes for dom-innerhtml');

    fireEvent.change(notes, { target: { value: 'checked by hand' } });
    fireEvent.blur(notes);

    expect(await screen.findByText('Saved')).toBeTruthy();
    expect(patch).toHaveBeenCalledTimes(1);
  });

  it('shows an empty state when there are no targets', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => jsonResponse({ targets: [] })),
    );

    renderPage();

    expect(await screen.findByText(/No targets yet/)).toBeTruthy();
  });
});

describe('describeLocation', () => {
  it('describes site-wide, script and page items', () => {
    expect(describeLocation({ ...item, pages: ['/', '/a'], scope: 'site' })).toBe(
      'Site-wide · seen on 2 pages',
    );
    expect(describeLocation({ ...item, pages: ['/'], resource: '/app.js', scope: 'script' })).toBe(
      '/app.js · loaded by 1 page',
    );
    expect(describeLocation({ ...item, pages: ['/login'] })).toBe('/login');
    expect(describeLocation({ ...item, pages: ['/a', '/b', '/c'] })).toBe('3 pages');
    expect(
      describeLocation({ ...item, pages: [], resource: 'tls-certificate', scope: 'site' }),
    ).toBe('Site-wide · TLS certificate');
  });
});
