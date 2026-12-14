import { Badge, Card, Group, Text } from '@mantine/core';
import { IconAlertTriangle, IconFileText } from '@tabler/icons-react';

import type { Site } from '../types';

import { plural } from '../utils/plural';
import { pageStatus, SEVERITY_COLORS, type SiteIssueSummary } from '../utils/severity';

interface PathCardProps {
  isSelected: boolean;
  onClick: () => void;
  site: Site;
  summary: SiteIssueSummary;
}

export function PathCard({ isSelected, onClick, site, summary }: PathCardProps) {
  return (
    <Card
      aria-current={isSelected ? 'page' : undefined}
      className={`path-card accent accent-${pageStatus(summary)} ${isSelected ? 'selected' : ''}`}
      component="button"
      onClick={onClick}
      padding="sm"
      radius="md"
      type="button"
    >
      <Group gap="xs" mb={4} wrap="nowrap">
        <IconFileText size={14} style={{ flexShrink: 0 }} />
        <Text fw={600} size="sm" style={{ wordBreak: 'break-all' }}>
          {site.path}
        </Text>
      </Group>
      <Text c={summary.total > 0 ? undefined : 'dimmed'} size="xs">
        {summary.total > 0 ? plural(summary.total, 'issue') : 'No issues found'}
      </Text>
      {summary.ruleHits > 0 && (
        <Text c="dimmed" size="xs">
          {plural(summary.ruleHits, 'rule hit')} to review
        </Text>
      )}
      {summary.errors > 0 && (
        <Group c="yellow.5" gap={4} wrap="nowrap">
          <IconAlertTriangle aria-hidden size={12} style={{ flexShrink: 0 }} />
          <Text inherit size="xs">
            {plural(summary.errors, 'analysis error')}
          </Text>
        </Group>
      )}
      {summary.worst && (
        <Badge color={SEVERITY_COLORS[summary.worst]} mt={4} size="xs" variant="light">
          {summary.worst.toUpperCase()}
        </Badge>
      )}
    </Card>
  );
}
