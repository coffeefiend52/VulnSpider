import type { ReactNode } from 'react';

import { Group, Paper, Stack, Text } from '@mantine/core';

import type { SeverityLevel } from '../types';

import { dismissedClass, useVerdict } from '../utils/verdicts';
import { SeverityBadge } from './SeverityBadge';
import { VerdictBadge } from './Verdict';

interface IssueCardProps {
  /** Shown between the heading and the description, e.g. a code snippet. */
  children?: ReactNode;
  description: string;
  /** What the description is, e.g. "Issue" or "Why flagged". */
  descriptionLabel?: string;
  /** Links the card to its checklist item, to show what was decided about it. */
  fingerprint?: string;
  /** Badges after the title. */
  labels?: ReactNode;
  /** A dimmed line under the title, e.g. where the issue is. */
  meta?: ReactNode;
  /** Set inside another card, so it stands out against that card. */
  nested?: boolean;
  recommendation: string;
  severity: SeverityLevel;
  title?: ReactNode;
}

/** One issue with its severity, what's wrong and how to fix it: the same for every check. */
export function IssueCard({
  children,
  description,
  descriptionLabel = 'Issue',
  fingerprint,
  labels,
  meta,
  nested = false,
  recommendation,
  severity,
  title,
}: IssueCardProps) {
  const verdict = useVerdict(fingerprint);
  const className = [
    'card',
    'issue-card',
    'accent',
    `accent-${severity}`,
    nested ? 'issue-card--nested' : '',
    dismissedClass(verdict),
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <Paper className={className} p="sm">
      <Stack gap="xs">
        {/* Severity first, as in finding titles and on the checklist. */}
        <Group gap="xs">
          <SeverityBadge severity={severity} />
          {title && (
            <Text fw={600} size="sm" style={{ wordBreak: 'break-word' }}>
              {title}
            </Text>
          )}
          {labels}
          <VerdictBadge fingerprint={fingerprint} />
        </Group>
        {meta && (
          <Text c="dimmed" size="xs">
            {meta}
          </Text>
        )}
        {children}
        <Text size="sm">
          <strong>{descriptionLabel}:</strong> {description}
        </Text>
        <Text size="sm">
          <strong>Recommendation:</strong> {recommendation}
        </Text>
      </Stack>
    </Paper>
  );
}
