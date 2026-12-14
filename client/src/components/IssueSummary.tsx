import { Badge, Group, Text } from '@mantine/core';

import type { SeverityLevel } from '../types';
import type { SiteIssueSummary } from '../utils/severity';

import { plural } from '../utils/plural';
import { SEVERITY_COLORS, SEVERITY_ORDER } from '../utils/severity';

const LABELS: Record<SeverityLevel, string> = {
  critical: 'Critical',
  high: 'High',
  info: 'Info',
  low: 'Low',
  medium: 'Medium',
};

interface IssueSummaryProps {
  summary: SiteIssueSummary;
}

/** A one-line count of issues by severity, plus what still needs checking by hand. */
export function IssueSummary({ summary }: IssueSummaryProps) {
  return (
    <Group aria-label="Issue summary" gap="xs" role="group">
      {summary.total === 0 ? (
        <Text c="dimmed" size="sm">
          No issues found
        </Text>
      ) : (
        SEVERITY_ORDER.filter((severity) => summary.counts[severity] > 0).map((severity) => (
          <Badge color={SEVERITY_COLORS[severity]} key={severity} size="lg" variant="light">
            {summary.counts[severity]} {LABELS[severity]}
          </Badge>
        ))
      )}
      {summary.ruleHits > 0 && (
        <Badge color="gray" size="lg" variant="outline">
          {plural(summary.ruleHits, 'rule hit')} to review
        </Badge>
      )}
      {summary.errors > 0 && (
        <Badge color="yellow" size="lg" variant="outline">
          {plural(summary.errors, 'analysis error')}
        </Badge>
      )}
    </Group>
  );
}
