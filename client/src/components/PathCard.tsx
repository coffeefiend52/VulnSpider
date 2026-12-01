import { Badge, Card, Group, Text } from '@mantine/core';
import { IconFileText } from '@tabler/icons-react';

import type { Site } from '../types';

import { plural } from '../utils/plural';
import { severityCounts } from '../utils/severityCounts';

interface PathCardProps {
  isSelected: boolean;
  onClick: () => void;
  site: Site;
}

const SEVERITY_COLOR = {
  critical: 'red',
  high: 'orange',
  medium: 'yellow',
} as const;

export function PathCard({ isSelected, onClick, site }: PathCardProps) {
  const counts = severityCounts(site.code_analysis);
  const vulnerable = site.code_analysis.filter((f) => f.vulnerabilities.length > 0).length;
  const errorCount = site.code_analysis_errors.length;

  const maxSeverity =
    (['critical', 'high', 'medium'] as const).find((severity) => counts[severity] > 0) ?? 'safe';

  return (
    <Card
      className={`path-card ${isSelected ? 'selected' : ''} severity-border-${maxSeverity}`}
      onClick={onClick}
      padding="sm"
      radius="md"
      style={{ cursor: 'pointer' }}
    >
      <Group gap="xs" mb={4} wrap="nowrap">
        <IconFileText size={14} style={{ flexShrink: 0 }} />
        <Text fw={600} size="sm" style={{ wordBreak: 'break-all' }}>
          {site.path}
        </Text>
      </Group>
      <Text c="dimmed" size="xs">
        {plural(site.code_analysis.length, 'finding')}
      </Text>
      {vulnerable > 0 && (
        <Text c="red.4" size="xs">
          {/* Counts findings, not vulnerabilities: one finding can have several. */}
          ⚠️ {vulnerable} with vulnerabilities
        </Text>
      )}
      {errorCount > 0 && (
        <Text c="yellow.5" size="xs">
          ⚠ {plural(errorCount, 'analysis error')}
        </Text>
      )}
      {maxSeverity !== 'safe' && (
        <Badge color={SEVERITY_COLOR[maxSeverity]} mt={4} size="xs" variant="light">
          {maxSeverity.toUpperCase()}
        </Badge>
      )}
    </Card>
  );
}
