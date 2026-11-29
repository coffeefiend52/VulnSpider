import { MantineProvider } from '@mantine/core';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { SseSkippedEvent } from '../types';

import { SkippedPagesPanel } from './SkippedPagesPanel';

const skipped: SseSkippedEvent[] = [
  {
    message: 'connection refused',
    path: '/down',
    reason: 'fetch_failed',
    type: 'skipped',
    url: 'https://example.com/down',
  },
  {
    message: 'Disallowed by robots.txt',
    path: '/private',
    reason: 'robots',
    type: 'skipped',
    url: 'https://example.com/private',
  },
];

function renderPanel(props: { pagesNotVisited: null | number; skipped: SseSkippedEvent[] }) {
  return render(
    <MantineProvider>
      <SkippedPagesPanel {...props} />
    </MantineProvider>,
  );
}

describe('SkippedPagesPanel', () => {
  it('lists each skipped page with its reason and the page-limit overflow', () => {
    renderPanel({ pagesNotVisited: 4, skipped });

    expect(screen.getByText('2 skipped')).toBeTruthy();
    expect(screen.getByText('4 over limit')).toBeTruthy();
    fireEvent.click(screen.getByText('Not scanned'));
    expect(screen.getByText('Failed to load')).toBeTruthy();
    expect(screen.getByText('Blocked by robots.txt')).toBeTruthy();
    expect(screen.getByText('connection refused')).toBeTruthy();
    expect(screen.getByText(/4 more links were found but not visited/)).toBeTruthy();
  });

  it('renders nothing when every page was scanned', () => {
    const { container } = renderPanel({ pagesNotVisited: 0, skipped: [] });

    expect(container.querySelector('.mantine-Accordion-root')).toBeNull();
  });
});
