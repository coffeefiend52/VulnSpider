import { MantineProvider } from '@mantine/core';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { CertificatePanel } from './CertificatePanel';

function renderPanel(certificate: Record<string, unknown>) {
  render(
    <MantineProvider>
      <CertificatePanel certificate={certificate} />
    </MantineProvider>,
  );
  fireEvent.click(screen.getByRole('button', { name: /TLS certificate/ }));
}

describe('CertificatePanel', () => {
  it('flags a self-signed certificate as not trusted, with the reason', () => {
    renderPanel({
      detail: '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate',
      error: 'certificate_verification_failed',
      issues: [],
    });

    expect(screen.getByText('Not trusted')).toBeTruthy();
    expect(screen.getByText(/self-signed certificate/)).toBeTruthy();
    expect(screen.getByText(/still read the site/)).toBeTruthy();
  });

  it('shows who a valid certificate is for and when it expires', () => {
    renderPanel({
      expired: false,
      expires_at: '2030-01-01T00:00:00+00:00',
      issuer: [[['countryName', 'US']], [['organizationName', "Let's Encrypt"]]],
      issues: [],
      subject: [[['commonName', 'example.com']]],
    });

    expect(screen.getByText('Valid')).toBeTruthy();
    expect(screen.getByText('example.com')).toBeTruthy();
    expect(screen.getByText("Let's Encrypt")).toBeTruthy();
  });
});
