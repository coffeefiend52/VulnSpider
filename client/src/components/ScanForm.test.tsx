import { MantineProvider } from '@mantine/core';
import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ScanForm } from './ScanForm';

afterEach(() => {
  vi.unstubAllGlobals();
});

async function renderForm(onScan = vi.fn()) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => ({ json: async () => ({ default: 'm', models: ['m'] }), ok: true })),
  );
  render(
    <MantineProvider>
      <ScanForm onScan={onScan} />
    </MantineProvider>,
  );
  await screen.findByDisplayValue('m');
  fireEvent.change(screen.getByPlaceholderText('https://example.com'), {
    target: { value: 'https://app.example.com/login' },
  });
  return onScan;
}

/** The input labelled *label*: Autocomplete gives its suggestion list the same label. */
function input(label: string) {
  return screen.getAllByLabelText(label).find((el) => el.tagName === 'INPUT')!;
}

describe('ScanForm custom headers', () => {
  it('says the headers go only to the site being scanned', async () => {
    await renderForm();

    expect(screen.getByText(/Added to every request to app\.example\.com/)).toBeTruthy();
  });

  it('passes added headers with the scan', async () => {
    const onScan = await renderForm();

    fireEvent.click(screen.getByRole('button', { name: 'Add header' }));
    fireEvent.change(input('Header 1 name'), {
      target: { value: 'Authorization' },
    });
    fireEvent.change(input('Header 1 value'), {
      target: { value: 'Bearer t' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Scan' }));

    expect(onScan).toHaveBeenCalledTimes(1);
    expect(onScan.mock.calls[0][0].headers).toMatchObject([
      { name: 'Authorization', value: 'Bearer t' },
    ]);
  });

  it("won't scan with a header the scanner sets itself, and says why", async () => {
    const onScan = await renderForm();

    fireEvent.click(screen.getByRole('button', { name: 'Add header' }));
    fireEvent.change(input('Header 1 name'), { target: { value: 'Host' } });
    fireEvent.change(input('Header 1 value'), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: 'Scan' }));

    expect(onScan).not.toHaveBeenCalled();
    expect(screen.getByText('Set by the scanner')).toBeTruthy();
  });

  it('removes a header', async () => {
    await renderForm();

    fireEvent.click(screen.getByRole('button', { name: 'Add header' }));
    fireEvent.click(screen.getByRole('button', { name: 'Remove header 1' }));

    expect(screen.queryByLabelText('Header 1 name')).toBeNull();
  });
});
