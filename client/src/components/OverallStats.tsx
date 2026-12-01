import { Group, Stack, Text } from '@mantine/core';

import type { ScanData, SeverityLevel } from '../types';

import { severityCounts } from '../utils/severityCounts';

interface OverallStatsProps {
  scanData: ScanData;
}

const SEVERITY_ROWS: { color: string; label: string; severity: SeverityLevel }[] = [
  { color: 'red.4', label: 'Critical', severity: 'critical' },
  { color: 'orange.4', label: 'High', severity: 'high' },
  { color: 'yellow.4', label: 'Medium', severity: 'medium' },
  { color: 'teal.4', label: 'Low', severity: 'low' },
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
  const allFindings = scanData.sites.flatMap((s) => s.code_analysis);
  const counts = severityCounts(allFindings);

  return (
    <Stack gap={4}>
      <StatRow label="Pages" value={scanData.sites.length} />
      <StatRow label="Findings" value={allFindings.length} />
      {SEVERITY_ROWS.filter(({ severity }) => counts[severity] > 0).map(
        ({ color, label, severity }) => (
          <StatRow color={color} key={severity} label={label} value={counts[severity]} />
        ),
      )}
    </Stack>
  );
}
