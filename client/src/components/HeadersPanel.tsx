import { Badge, Code, Group, Paper, Stack, Text } from '@mantine/core';

import type { HeaderFinding } from '../types';

import { sortBySeverity } from '../utils/severity';
import { dismissedClass, useVerdict } from '../utils/verdicts';
import { SeverityBadge } from './SeverityBadge';
import { VerdictBadge } from './Verdict';

interface HeadersPanelProps {
  findings: HeaderFinding[];
}

export function HeadersPanel({ findings }: HeadersPanelProps) {
  if (findings.length === 0) {
    return (
      <Text c="dimmed" mt="xl" ta="center">
        ✅ All security headers are present and correctly configured
      </Text>
    );
  }

  return (
    <Stack gap="sm">
      {sortBySeverity(findings, (f) => f.severity).map((finding, idx) => (
        <HeaderCard finding={finding} key={idx} />
      ))}
    </Stack>
  );
}

export function HeaderCard({ finding }: { finding: HeaderFinding }) {
  const verdict = useVerdict(finding.fingerprint);
  return (
    <Paper
      className={`vuln-paper vuln-${finding.severity} ${dismissedClass(verdict)}`.trim()}
      p="sm"
      radius="sm"
    >
      <Group gap="xs" justify="space-between" mb={4}>
        <Group gap="xs">
          <Text fw={600} size="sm">
            {finding.header}
          </Text>
          <Badge color={finding.present ? 'blue' : 'gray'} size="xs" variant="light">
            {finding.present ? 'Present' : 'Missing'}
          </Badge>
          <VerdictBadge fingerprint={finding.fingerprint} />
        </Group>
        <SeverityBadge severity={finding.severity} />
      </Group>
      {finding.value && (
        <Text c="dimmed" mb={4} size="xs">
          Value: <Code>{finding.value}</Code>
        </Text>
      )}
      <Text size="sm">
        <strong>Issue:</strong> {finding.description}
      </Text>
      <Text size="sm">
        <strong>Recommendation:</strong> {finding.recommendation}
      </Text>
    </Paper>
  );
}
