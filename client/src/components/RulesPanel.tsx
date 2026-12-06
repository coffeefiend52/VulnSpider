import { Badge, Code, Group, Paper, Stack, Text } from '@mantine/core';

import type { PrefilterCandidate } from '../types';

import { dismissedClass, useVerdict } from '../utils/verdicts';
import { SeverityBadge } from './SeverityBadge';
import { VerdictBadge } from './Verdict';

interface RulesPanelProps {
  candidates: PrefilterCandidate[];
}

const SEVERITY_RANK: Record<PrefilterCandidate['severity'], number> = {
  critical: 0,
  high: 1,
  info: 4,
  low: 3,
  medium: 2,
};

export function RulesPanel({ candidates }: RulesPanelProps) {
  if (candidates.length === 0) {
    return (
      <Text c="dimmed" mt="xl" ta="center">
        ✅ No pre-filter rules matched
      </Text>
    );
  }

  const sorted = [...candidates].sort(
    (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity],
  );

  return (
    <Stack gap="sm">
      <Text c="dimmed" size="xs">
        Rule hits are places to look, not confirmed vulnerabilities. Check each one against the code
        before acting on it.
      </Text>
      {sorted.map((candidate, idx) => (
        <RuleHit
          candidate={candidate}
          key={`${candidate.rule_id}-${candidate.source}-${candidate.line}-${idx}`}
        />
      ))}
    </Stack>
  );
}

function RuleHit({ candidate }: { candidate: PrefilterCandidate }) {
  const verdict = useVerdict(candidate.fingerprint);
  return (
    <Paper
      className={`vuln-paper vuln-${candidate.severity} ${dismissedClass(verdict)}`.trim()}
      p="sm"
      radius="sm"
    >
      <Group gap="xs" justify="space-between" mb={4}>
        <Group gap="xs">
          <Text fw={600} size="sm">
            {candidate.rule_id}
          </Text>
          <Badge color="gray" size="xs" variant="light">
            Rule hit
          </Badge>
          <VerdictBadge fingerprint={candidate.fingerprint} />
        </Group>
        <SeverityBadge severity={candidate.severity} />
      </Group>
      <Text c="dimmed" mb={4} size="xs">
        {candidate.source}, line {candidate.line} · {candidate.kind}
      </Text>
      <Code block mb={4}>
        {candidate.snippet}
      </Code>
      <Text size="sm">
        <strong>Why flagged:</strong> {candidate.description}
      </Text>
      <Text size="sm">
        <strong>Recommendation:</strong> {candidate.recommendation}
      </Text>
    </Paper>
  );
}
