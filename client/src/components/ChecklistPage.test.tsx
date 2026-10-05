import { MantineProvider } from '@mantine/core';
import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ChecklistPage } from './ChecklistPage';

const target = { id: 1, base_url: 'https://ctf.example', created_at: '2026-01-01T00:00:00+00:00', scan_count: 1 };
const scan = {
  id: 1,
  started_at: '2026-01-01T00:00:00+00:00',
  finished_at: '2026-01-01T00:00:01+00:00',
  options: { max_pages: 5, max_depth: null, respect_robots: false, model: 'm' },
  status: 'complete',
};
const item = {
  fingerprint: 'abc123',
  kind: 'dom-sink',
  page_path: '/',
  title: 'dom-innerhtml',
  severity: 'high',
  status: 'open',
  notes: '',
  first_seen_scan_id: 1,
  last_seen_scan_id: 1,
};

function jsonResponse(body: unknown, ok = true, status = 200) {
  return { ok, status, json: async () => body } as unknown as Response;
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

  it('shows an empty state when there are no targets', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => jsonResponse({ targets: [] })),
    );

    renderPage();

    expect(await screen.findByText(/No targets yet/)).toBeTruthy();
  });
});
