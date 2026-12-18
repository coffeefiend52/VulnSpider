import { MantineProvider } from '@mantine/core';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';

import { ColorSchemeToggle } from './ColorSchemeToggle';

function renderToggle() {
  return render(
    <MantineProvider defaultColorScheme="dark">
      <ColorSchemeToggle />
    </MantineProvider>,
  );
}

const scheme = () => document.documentElement.getAttribute('data-mantine-color-scheme');

describe('ColorSchemeToggle', () => {
  afterEach(() => {
    cleanup();
    localStorage.clear();
  });

  it('switches between dark and light mode, and remembers the choice', () => {
    renderToggle();
    expect(scheme()).toBe('dark');

    fireEvent.click(screen.getByRole('button', { name: 'Switch to light mode' }));
    expect(scheme()).toBe('light');
    expect(localStorage.getItem('mantine-color-scheme-value')).toBe('light');

    fireEvent.click(screen.getByRole('button', { name: 'Switch to dark mode' }));
    expect(scheme()).toBe('dark');
  });
});
