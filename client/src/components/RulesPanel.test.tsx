import { MantineProvider } from '@mantine/core';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { PrefilterCandidate } from '../types';
import { RulesPanel } from './RulesPanel';

function candidate(overrides: Partial<PrefilterCandidate>): PrefilterCandidate {
  return {
    source: 'page',
    rule_id: 'dom-innerhtml',
    kind: 'dom-sink',
    severity: 'high',
    line: 1,
    snippet: 'el.innerHTML = x;',
    description: 'sink',
    recommendation: 'fix it',
    ...overrides,
  };
}

function renderPanel(candidates: PrefilterCandidate[]) {
  return render(
    <MantineProvider>
      <RulesPanel candidates={candidates} />
    </MantineProvider>,
  );
}

describe('RulesPanel', () => {
  it('shows the empty state when no rules matched', () => {
    renderPanel([]);
    expect(screen.getByText(/No pre-filter rules matched/)).toBeTruthy();
  });

  it('shows each hit with its rule, location, and snippet', () => {
    renderPanel([candidate({ rule_id: 'js-eval', source: '/app.js', line: 12, snippet: 'eval(x);' })]);

    expect(screen.getByText('js-eval')).toBeTruthy();
    expect(screen.getByText('Rule hit')).toBeTruthy();
    expect(screen.getByText(/\/app\.js, line 12/)).toBeTruthy();
    expect(screen.getByText('eval(x);')).toBeTruthy();
  });

  it('orders hits by severity, most serious first', () => {
    renderPanel([
      candidate({ rule_id: 'low-one', severity: 'low' }),
      candidate({ rule_id: 'critical-one', severity: 'critical' }),
      candidate({ rule_id: 'medium-one', severity: 'medium' }),
    ]);

    const ids = screen
      .getAllByText(/-one$/)
      .map((el) => el.textContent);
    expect(ids).toEqual(['critical-one', 'medium-one', 'low-one']);
  });
});
