import { Group, Stack, Text } from '@mantine/core';
import { useContext } from 'react';

import type { ScanData, SeverityLevel } from '../types';

import { summarizeSites } from '../utils/severity';
import { VerdictContext } from '../utils/verdicts';

interface OverallStatsProps {
  scanData: ScanData;
}

const SEVERITY_ROWS: { color: string; label: string; severity: SeverityLevel }[] = [
  { color: 'red.4', label: 'Critical', severity: 'critical' },
  { color: 'orange.4', label: 'High', severity: 'high' },
  { color: 'yellow.4', label: 'Medium', severity: 'medium' },
  { color: 'teal.4', label: 'Low', severity: 'low' },
  { color: 'gray.5', label: 'Info', severity: 'info' },
];

function StatRow({ color, label, value }: { color?: string; label: string; value: number }) {
  return (
    <Group justify="space-between">
      <Text c={color ?? 'dimmed'} size="xs">
        {label}
      </Text>
      <Text c={color} fw={color ? 700 : 600} size="xs">
        {value}
      </Text>
    </Group>
  );
}

export function OverallStats({ scanData }: OverallStatsProps) {
  const summary = summarizeSites(scanData.sites, useContext(VerdictContext));

  return (
    <Stack gap={4}>
      <StatRow label="Pages" value={scanData.sites.length} />
      <StatRow label="Issues" value={summary.total} />
      {SEVERITY_ROWS.filter(({ severity }) => summary.counts[severity] > 0).map(
        ({ color, label, severity }) => (
          <StatRow color={color} key={severity} label={label} value={summary.counts[severity]} />
        ),
      )}
      {summary.ruleHits > 0 && <StatRow label="Rule hits to review" value={summary.ruleHits} />}
      {summary.errors > 0 && (
        <StatRow color="yellow.5" label="Analysis errors" value={summary.errors} />
      )}
    </Stack>
  );
}
