import { MantineProvider } from '@mantine/core';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { UNAUTHORIZED_EVENT } from './api';
import App from './App';

function response(status: number, body: unknown = {}) {
  return { json: async () => body, ok: status < 400, status } as unknown as Response;
}

/** Stub fetch with a tiny account server: one existing user, alice / password123. */
function stubServer(initialUser: null | string) {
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
