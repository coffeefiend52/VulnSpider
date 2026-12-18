import { Accordion, Badge, Code, Group, Stack, Text } from '@mantine/core';
import { IconAlertTriangle } from '@tabler/icons-react';

import type { ScanData } from '../types';

import { plural } from '../utils/plural';
import { STATUS_COLORS } from '../utils/severity';

/**
 * The certificate report from the server (crawler/ssl_utils.py): either
 * Python's ssl.getpeercert() plus derived fields, or an error.
 */
interface CertificateReport {
  detail?: string;
  error?: string;
  expired?: boolean;
  expires_at?: null | string;
  issuer?: [string, string][][];
  issues?: string[];
  subject?: [string, string][][];
}

interface CertificatePanelProps {
  certificate: NonNullable<ScanData['certificate']>;
}

const ERROR_LABELS: Record<string, string> = {
  certificate_verification_failed: 'Not trusted',
  connection_refused: 'Connection refused',
  disallowed_address: 'Not checked',
  network_error: 'Network error',
  ssl_error: 'TLS error',
  timeout: 'Timed out',
};

/** A name's commonName (or organizationName), from getpeercert()'s nested pairs. */
function commonName(name: [string, string][][] | undefined): null | string {
  const pairs = name?.flat() ?? [];
  const find = (key: string) => pairs.find(([k]) => k === key)?.[1];
  return find('commonName') ?? find('organizationName') ?? null;
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <Text size="sm">
      <Text c="dimmed" component="span" size="sm">
        {label}:{' '}
      </Text>
      <Code style={{ wordBreak: 'break-all' }}>{value}</Code>
    </Text>
  );
}

export function CertificatePanel({ certificate }: CertificatePanelProps) {
  const report = certificate as CertificateReport;
  const issues = report.issues ?? [];

  const badge = report.error ? (
    <Badge color={STATUS_COLORS.failed} size="xs" variant="light">
      {ERROR_LABELS[report.error] ?? 'Error'}
    </Badge>
  ) : report.expired ? (
    <Badge color={STATUS_COLORS.failed} size="xs" variant="light">
      Expired
    </Badge>
  ) : issues.length > 0 ? (
    <Badge color={STATUS_COLORS.warning} size="xs" variant="light">
      {plural(issues.length, 'issue')}
    </Badge>
  ) : (
    <Badge color={STATUS_COLORS.ok} size="xs" variant="light">
      Valid
    </Badge>
  );

  const subject = commonName(report.subject);
  const issuer = commonName(report.issuer);

  return (
    <Accordion classNames={{ item: 'card' }} variant="separated">
      <Accordion.Item value="certificate">
        <Accordion.Control>
          <Group gap="xs">
            <Text fw={600} size="sm">
              TLS certificate
            </Text>
            {badge}
          </Group>
        </Accordion.Control>
        <Accordion.Panel>
          {report.error ? (
            <Stack gap="xs">
              <Text c="dimmed" size="sm" style={{ wordBreak: 'break-word' }}>
                {report.detail ?? report.error}
              </Text>
              {report.error === 'certificate_verification_failed' && (
                <Text c="dimmed" size="sm">
                  Browsers would warn visitors about this certificate. The scan still read the
                  site&apos;s pages.
                </Text>
              )}
            </Stack>
          ) : (
            <Stack gap="xxs">
              {subject && <Row label="Subject" value={subject} />}
              {issuer && <Row label="Issuer" value={issuer} />}
              {report.expires_at && (
                <Row label="Expires" value={new Date(report.expires_at).toLocaleDateString()} />
              )}
              {issues.map((issue, i) => (
                <Group
                  align="flex-start"
                  c="var(--mantine-color-yellow-text)"
                  gap="xxs"
                  key={i}
                  wrap="nowrap"
                >
                  <IconAlertTriangle
                    aria-hidden
                    size={14}
                    style={{ flexShrink: 0, marginTop: 3 }}
                  />
                  <Text inherit size="sm">
                    {issue}
                  </Text>
                </Group>
              ))}
            </Stack>
          )}
        </Accordion.Panel>
      </Accordion.Item>
    </Accordion>
  );
}
