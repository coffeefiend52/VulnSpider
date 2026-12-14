import { Badge, Card, Group, Text } from '@mantine/core';
import { IconFileText } from '@tabler/icons-react';
import { useContext } from 'react';

import type { Site } from '../types';

import { plural } from '../utils/plural';
import { summarizeSite } from '../utils/severity';
import { VerdictContext } from '../utils/verdicts';

interface PathCardProps {
  isSelected: boolean;
  onClick: () => void;
  site: Site;
}

const SEVERITY_COLOR = {
  critical: 'red',
  high: 'orange',
  low: 'teal',
  medium: 'yellow',
} as const;

export function PathCard({ isSelected, onClick, site }: PathCardProps) {
  const summary = summarizeSite(site, useContext(VerdictContext));
  // Only a page with nothing at all to look at is shown as clean: rule hits
  // and code the model couldn't analyse still need a person to check them.
  const border = summary.worst ?? (summary.ruleHits > 0 || summary.errors > 0 ? 'review' : 'clean');

  return (
    <Card
      className={`path-card ${isSelected ? 'selected' : ''} severity-border-${border}`}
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
      <Text c={summary.total > 0 ? undefined : 'dimmed'} size="xs">
        {summary.total > 0 ? plural(summary.total, 'issue') : 'No issues found'}
      </Text>
      {summary.ruleHits > 0 && (
        <Text c="dimmed" size="xs">
          {plural(summary.ruleHits, 'rule hit')} to review
        </Text>
      )}
      {summary.errors > 0 && (
        <Text c="yellow.5" size="xs">
          ⚠ {plural(summary.errors, 'analysis error')}
        </Text>
      )}
      {summary.worst && (
        <Badge color={SEVERITY_COLOR[summary.worst]} mt={4} size="xs" variant="light">
          {summary.worst.toUpperCase()}
        </Badge>
      )}
    </Card>
  );
}
