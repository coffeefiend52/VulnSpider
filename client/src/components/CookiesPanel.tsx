import { Badge, Code, Group, Paper, Stack, Text } from '@mantine/core';

import type { CookieFinding, CookieIssue } from '../types';

import { sortBySeverity, worstSeverity } from '../utils/severity';
import { dismissedClass, useVerdict } from '../utils/verdicts';
import { SeverityBadge } from './SeverityBadge';
import { VerdictBadge } from './Verdict';

/** One cookie issue; *cookieName* labels it when it's shown away from its cookie. */
export function CookieIssueCard({
  cookieName,
  issue,
}: {
  cookieName?: string;
  issue: CookieIssue;
}) {
  const verdict = useVerdict(issue.fingerprint);
  return (
    <Paper
      className={`vuln-paper vuln-${issue.severity} ${dismissedClass(verdict)}`.trim()}
      p="sm"
      radius="sm"
    >
      <Group gap="xs" justify="space-between" mb={4}>
        <Group gap="xs">
          <Text fw={600} size="sm">
            {cookieName ? `🍪 ${cookieName}: ${issue.attribute}` : issue.attribute}
          </Text>
          <VerdictBadge fingerprint={issue.fingerprint} />
        </Group>
        <SeverityBadge severity={issue.severity} />
      </Group>
      <Text size="sm">
        <strong>Issue:</strong> {issue.description}
      </Text>
      <Text size="sm">
        <strong>Recommendation:</strong> {issue.recommendation}
      </Text>
    </Paper>
  );
}

interface CookiesPanelProps {
  findings: CookieFinding[];
}

export function CookiesPanel({ findings }: CookiesPanelProps) {
  if (findings.length === 0) {
    return (
      <Text c="dimmed" mt="xl" ta="center">
        ✅ No Set-Cookie headers found on this page
      </Text>
    );
  }

  return (
    <Stack gap="sm">
      {sortBySeverity(findings, (c) => worstSeverity(c.issues.map((i) => i.severity))).map(
        (cookie, idx) => (
          <Paper key={idx} p="sm" radius="sm" withBorder>
            <Group gap="xs" mb={6}>
              <Text fw={600} size="sm">
                🍪 {cookie.name}
              </Text>
              {cookie.issues.length > 0 ? (
                <Badge color="orange" size="xs" variant="light">
                  {cookie.issues.length} issue{cookie.issues.length !== 1 ? 's' : ''}
                </Badge>
              ) : (
                <Badge color="teal" size="xs" variant="light">
                  OK
                </Badge>
              )}
            </Group>
            <Text c="dimmed" mb={cookie.issues.length > 0 ? 8 : 0} size="xs">
              <Code>{cookie.raw}</Code>
            </Text>
            {cookie.issues.length > 0 && (
              <Stack gap="xs">
                {sortBySeverity(cookie.issues, (i) => i.severity).map((issue, i) => (
                  <CookieIssueCard issue={issue} key={i} />
                ))}
              </Stack>
            )}
          </Paper>
        ),
      )}
    </Stack>
  );
}
