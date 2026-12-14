import { Badge, Code, Stack, Text } from '@mantine/core';

import type { PrefilterCandidate } from '../types';

import { sortBySeverity } from '../utils/severity';
import { EmptyState } from './EmptyState';
import { IssueCard } from './IssueCard';

interface RulesPanelProps {
  candidates: PrefilterCandidate[];
}

export function RulesPanel({ candidates }: RulesPanelProps) {
  if (candidates.length === 0) {
    return <EmptyState>No pre-filter rules matched</EmptyState>;
  }

  const sorted = sortBySeverity(candidates, (c) => c.severity);

  return (
    <Stack gap="sm">
      <Text c="dimmed" size="xs">
        Rule hits are places to look, not confirmed vulnerabilities. Check each one against the code
        before acting on it.
      </Text>
      {sorted.map((candidate, idx) => (
        <IssueCard
          description={candidate.description}
          descriptionLabel="Why flagged"
          fingerprint={candidate.fingerprint}
          key={`${candidate.rule_id}-${candidate.source}-${candidate.line}-${idx}`}
          labels={
            <Badge color="gray" size="xs" variant="light">
              Rule hit
            </Badge>
          }
          meta={`${candidate.source}, line ${candidate.line} · ${candidate.kind}`}
          recommendation={candidate.recommendation}
          severity={candidate.severity}
          title={candidate.rule_id}
        >
          <Code block>{candidate.snippet}</Code>
        </IssueCard>
      ))}
    </Stack>
  );
}
