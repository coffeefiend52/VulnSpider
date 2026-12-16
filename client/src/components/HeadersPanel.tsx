import { Badge, Code, Stack } from '@mantine/core';

import type { HeaderFinding } from '../types';

import { sortBySeverity, STATUS_COLORS } from '../utils/severity';
import { EmptyState } from './EmptyState';
import { IssueCard } from './IssueCard';

interface HeadersPanelProps {
  findings: HeaderFinding[];
}

export function HeadersPanel({ findings }: HeadersPanelProps) {
  if (findings.length === 0) {
    return <EmptyState>All security headers are present and correctly configured</EmptyState>;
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
  return (
    <IssueCard
      description={finding.description}
      fingerprint={finding.fingerprint}
      labels={
        // A fact about the header, not a verdict: the severity says how bad it is.
        <Badge color={STATUS_COLORS.neutral} size="xs" variant="light">
          {finding.present ? 'Present' : 'Missing'}
        </Badge>
      }
      meta={
        finding.value && (
          <>
            Value: <Code>{finding.value}</Code>
          </>
        )
      }
      recommendation={finding.recommendation}
      severity={finding.severity}
      title={finding.header}
    />
  );
}
