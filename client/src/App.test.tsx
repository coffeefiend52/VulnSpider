import { MantineProvider } from '@mantine/core';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { UNAUTHORIZED_EVENT } from './api';
import App from './App';

function response(status: number, body: unknown = {}) {
  return { json: async () => body, ok: status < 400, status } as unknown as Response;
}

/**
 * Stub fetch with a tiny account server: one existing user, alice / password123.
 * *crawl* answers POST /crawl.
 */
function stubServer(
  initialUser: null | string,
  crawl?: () => Promise<Response>,
  routes: Record<string, unknown> = {},
) {
  let user = initialUser;
  const accounts = new Map([['alice', 'password123']]);
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, string>) : {};
    if (url.endsWith('/auth/session')) {
      return user ? response(200, { username: user }) : response(401);
    }
    if (url.endsWith('/auth/login')) {
      if (accounts.get(body.username) !== body.password) {
        return response(401, { error: 'Incorrect username or password' });
      }
      user = body.username;
      return response(200, { username: user });
    }
    if (url.endsWith('/auth/register')) {
      if (accounts.has(body.username)) {
        return response(409, { error: { username: ['That username is taken'] } });
      }
      accounts.set(body.username, body.password);
      user = body.username;
      return response(201, { username: user });
    }
    if (url.endsWith('/auth/logout')) {
      user = null;
      return response(204);
    }
    if (url.endsWith('/models')) return response(200, { default: 'm', models: ['m'] });
    if (url.endsWith('/crawl') && crawl) return crawl();
    const path = new URL(url).pathname;
    if (path in routes) return response(200, routes[path]);
    throw new Error(`unexpected ${url}`);
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function renderApp() {
  return render(
    <MantineProvider>
      <App />
    </MantineProvider>,
  );
}

function fill(label: string, value: string) {
  // Anchored, so "Password" doesn't also match "Confirm password"; Mantine
  // appends a required-field asterisk to each label.
  fireEvent.change(screen.getByLabelText(new RegExp(`^${label}`)), { target: { value } });
}

async function openRegisterForm() {
  fireEvent.click(await screen.findByRole('button', { name: 'Create an account' }));
}

afterEach(() => {
  vi.unstubAllGlobals();
  // The app keeps the address bar in step with the scan shown.
  window.history.replaceState(null, '', '/');
});

describe('App authentication', () => {
  it('shows the sign-in screen when there is no session', async () => {
    stubServer(null);
    renderApp();

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Checklist' })).toBeNull();
  });

  it('goes straight to the scanner with an existing session, showing the username', async () => {
    stubServer('alice');
    renderApp();

    expect(await screen.findByRole('button', { name: 'Sign out' })).toBeTruthy();
    expect(screen.getByText('alice')).toBeTruthy();
  });

  it('rejects a wrong password, then signs in with the right one', async () => {
    const fetchMock = stubServer(null);
    renderApp();
    await screen.findByRole('heading', { name: 'Sign in' });

    fill('Username', 'alice');
    fill('Password', 'nope-nope');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Incorrect username or password')).toBeTruthy();

    fill('Password', 'password123');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('button', { name: 'Sign out' })).toBeTruthy();

    // Every request must carry the session cookie.
    for (const [, init] of fetchMock.mock.calls) {
      expect((init as RequestInit | undefined)?.credentials).toBe('include');
    }
  });

  it('creates an account and signs in to it', async () => {
    stubServer(null);
    renderApp();
    await openRegisterForm();

    fill('Username', 'bob');
    fill('Password', 'password456');
    fill('Confirm password', 'password456');
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByRole('button', { name: 'Sign out' })).toBeTruthy();
    expect(screen.getByText('bob')).toBeTruthy();
  });

  it('catches mismatched passwords before sending anything', async () => {
    const fetchMock = stubServer(null);
    renderApp();
    await openRegisterForm();
    const callsBefore = fetchMock.mock.calls.length;

    fill('Username', 'bob');
    fill('Password', 'password456');
    fill('Confirm password', 'password789');
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('Passwords do not match')).toBeTruthy();
    expect(fetchMock.mock.calls.length).toBe(callsBefore);
  });

  it('shows the server field error when the username is taken', async () => {
    stubServer(null);
    renderApp();
    await openRegisterForm();

    fill('Username', 'alice');
    fill('Password', 'password456');
    fill('Confirm password', 'password456');
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('That username is taken')).toBeTruthy();
  });

  it('returns to the sign-in screen when any request is rejected as unauthorized', async () => {
    stubServer('alice');
    renderApp();
    await screen.findByRole('button', { name: 'Sign out' });

    act(() => {
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    });

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeTruthy();
  });

  it('signs out', async () => {
    stubServer('alice');
    renderApp();

    fireEvent.click(await screen.findByRole('button', { name: 'Sign out' }));

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeTruthy();
    expect(screen.queryByText('alice')).toBeNull();
  });
});

/** A /crawl response whose stream sends each pushed chunk, until end(). */
function controllableStream() {
  const encoder = new TextEncoder();
  const chunks: string[] = [];
  let wake = () => {};
  let ended = false;
  const read = async (): Promise<ReadableStreamReadResult<Uint8Array>> => {
    while (chunks.length === 0 && !ended) {
      await new Promise<void>((resolve) => (wake = resolve));
    }
    const chunk = chunks.shift();
    return chunk === undefined
      ? { done: true, value: undefined }
      : { done: false, value: encoder.encode(chunk) };
  };
  return {
    end() {
      ended = true;
      wake();
    },
    push(event: object) {
      chunks.push(`data: ${JSON.stringify(event)}\n\n`);
      wake();
    },
    response: { body: { getReader: () => ({ read }) }, ok: true } as unknown as Response,
  };
}

const PAGE = {
  code_analysis: [],
  code_analysis_errors: [],
  cookie_analysis: [],
  header_analysis: [],
  html_content: '',
  links: [],
  path: '/first',
  prefilter_candidates: [],
  response_headers: [],
  truncated_sources: [],
};

describe('App scanning', () => {
  async function submitScan(url: string) {
    // Wait for the models to load, which enables the Scan button.
    await screen.findByDisplayValue('m');
    fireEvent.change(screen.getByPlaceholderText('https://example.com'), {
      target: { value: url },
    });
    // Not the header's Scan button, which switches page.
    const submit = screen
      .getAllByRole('button', { name: 'Scan' })
      .find((button) => button.getAttribute('type') === 'submit');
    fireEvent.click(submit!);
  }

  it('leaves the form as soon as a scan starts and shows pages as they arrive', async () => {
    const stream = controllableStream();
    stubServer('alice', async () => stream.response);
    renderApp();

    await submitScan('https://example.com');

    // Before any page has been analysed.
    expect(await screen.findByText('Scanning https://example.com')).toBeTruthy();
    expect(screen.getByText('Waiting for the first page…')).toBeTruthy();
    expect(screen.getByRole('progressbar', { name: 'Scan in progress' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Stop scan' })).toBeTruthy();
    expect(screen.queryByPlaceholderText('https://example.com')).toBeNull();

    act(() => stream.push({ page: PAGE, type: 'page' }));
    expect(await screen.findByRole('heading', { name: '/first' })).toBeTruthy();
    expect(screen.queryByText('Waiting for the first page…')).toBeNull();
    // Still running.
    expect(screen.getByRole('progressbar', { name: 'Scan in progress' })).toBeTruthy();

    act(() => {
      stream.push({ certificate: null, pages_not_visited: 0, robots_txt: null, type: 'done' });
      stream.end();
    });
    expect(await screen.findByRole('button', { name: 'New scan' })).toBeTruthy();
    expect(screen.queryByRole('progressbar', { name: 'Scan in progress' })).toBeNull();
  });

  it("puts the scan's address in the URL once it starts", async () => {
    const stream = controllableStream();
    stubServer('alice', async () => stream.response);
    renderApp();

    await submitScan('https://example.com');
    act(() => stream.push({ scan_id: 7, target_id: 3, type: 'started' }));

    await vi.waitFor(() => expect(window.location.pathname).toBe('/scans/7'));
    act(() => stream.end());
  });

  it('returns to a filled-in form when the scan is rejected', async () => {
    stubServer('alice', async () => response(400, { error: 'Invalid URL' }));
    renderApp();

    await submitScan('https://bad.example');

    const input = await screen.findByPlaceholderText('https://example.com');
    expect((input as HTMLInputElement).value).toBe('https://bad.example');
  });
});

describe('App saved scans', () => {
  const candidate = {
    description: 'sink',
    fingerprint: 'fp-1',
    kind: 'dom-sink',
    line: 3,
    recommendation: 'fix it',
    rule_id: 'dom-innerhtml',
    severity: 'high',
    snippet: 'el.innerHTML = x;',
    source: 'page',
  };
  const savedScan = {
    done: null,
    last_seq: 1,
    pages: [{ ...PAGE, prefilter_candidates: [candidate] }],
    scan: {
      base_url: 'https://example.com',
      finished_at: '2026-12-05T10:05:00+00:00',
      id: 7,
      options: { max_depth: null, max_pages: 5, model: 'm', respect_robots: false },
      page_count: 1,
      results_stored: true,
      skipped_count: 0,
      started_at: '2026-12-05T10:00:00+00:00',
      status: 'interrupted',
      target_id: 3,
    },
    skipped: [],
  };
  const checklist = {
    items: [
      {
        fingerprint: 'fp-1',
        first_seen_scan_id: 7,
        in_latest_scan: 'found',
        kind: 'dom-sink',
        last_seen_scan_id: 7,
        notes: 'fixed markup only',
        pages: ['/first'],
        resource: 'page',
        scope: 'page',
        severity: 'high',
        status: 'false_positive',
        title: 'dom-innerhtml',
      },
    ],
  };

  it('opens the scan in the URL, with what the checklist says about its findings', async () => {
    window.history.replaceState(null, '', '/scans/7');
    stubServer('alice', undefined, {
      '/scans/7': savedScan,
      '/targets/3/checklist': checklist,
    });
    renderApp();

    expect(await screen.findByRole('heading', { name: '/first' })).toBeTruthy();
    expect(screen.getByText('Interrupted')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'New scan' })).toBeTruthy();

    fireEvent.click(screen.getByRole('tab', { name: /Rule hits/ }));
    expect(await screen.findByText('Marked false positive')).toBeTruthy();
  });

  it('lists the most severe pages first and opens the site overview', async () => {
    window.history.replaceState(null, '', '/scans/7');
    const header = {
      description: 'No CSP',
      header: 'Content-Security-Policy',
      present: false,
      recommendation: 'r',
      severity: 'critical',
      value: null,
    };
    stubServer('alice', undefined, {
      '/scans/7': {
        ...savedScan,
        pages: [PAGE, { ...PAGE, header_analysis: [header], path: '/second' }],
      },
      '/targets/3/checklist': { items: [] },
    });
    renderApp();
    await screen.findByRole('heading', { name: '/first' });

    const nav = screen.getByRole('navigation', { name: 'Scanned pages' });
    const text = nav.textContent ?? '';
    expect(text.indexOf('/second')).toBeLessThan(text.indexOf('/first'));

    fireEvent.click(within(nav).getByText('Site overview'));
    expect(await screen.findByRole('heading', { name: 'Site overview' })).toBeTruthy();
    expect(screen.getByText('Pages needing attention')).toBeTruthy();
    expect(screen.getByText('Site checks')).toBeTruthy();
  });

  it('moves through the page list with the arrow keys', async () => {
    window.history.replaceState(null, '', '/scans/7');
    stubServer('alice', undefined, {
      '/scans/7': { ...savedScan, pages: [PAGE, { ...PAGE, path: '/second' }] },
      '/targets/3/checklist': { items: [] },
    });
    renderApp();
    await screen.findByRole('heading', { name: '/first' });

    const first = screen.getByRole('button', { name: /^\/first/ });
    expect(first.getAttribute('aria-current')).toBe('page');
    fireEvent.keyDown(first, { key: 'ArrowDown' });

    expect(await screen.findByRole('heading', { name: '/second' })).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: /^\/second/ }));
    fireEvent.keyDown(document.activeElement!, { key: 'Home' });
    expect(await screen.findByRole('heading', { name: 'Site overview' })).toBeTruthy();
  });

  it('goes back to the form, and to /, on New scan', async () => {
    window.history.replaceState(null, '', '/scans/7');
    stubServer('alice', undefined, {
      '/scans/7': savedScan,
      '/targets/3/checklist': checklist,
    });
    renderApp();

    fireEvent.click(await screen.findByRole('button', { name: 'New scan' }));

    expect(await screen.findByPlaceholderText('https://example.com')).toBeTruthy();
    expect(window.location.pathname).toBe('/');
  });
});
