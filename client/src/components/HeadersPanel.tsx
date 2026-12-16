import { Code, Stack } from '@mantine/core';

import type { HeaderFinding } from '../types';

import { sortBySeverity } from '../utils/severity';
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
      // Whether it's there is a fact, not a verdict, so it's plain text.
      meta={
        finding.present ? (
          <>
            Present{finding.value && ' · value '}
            {finding.value && <Code>{finding.value}</Code>}
          </>
        ) : (
          'Missing'
        )
      }
      recommendation={finding.recommendation}
      severity={finding.severity}
      title={finding.header}
    />
  );
}
