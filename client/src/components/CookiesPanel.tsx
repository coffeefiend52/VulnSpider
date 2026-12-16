import { Badge, Code, Group, Paper, Stack, Text } from '@mantine/core';
import { IconCookie } from '@tabler/icons-react';

import type { CookieFinding, CookieIssue } from '../types';

import { plural } from '../utils/plural';
import { sortBySeverity, STATUS_COLORS, worstSeverity } from '../utils/severity';
import { EmptyState } from './EmptyState';
import { IssueCard } from './IssueCard';

function CookieName({ name }: { name: string }) {
  return (
    <Group component="span" gap={4} wrap="nowrap">
      <IconCookie aria-hidden size={14} style={{ flexShrink: 0 }} />
      {name}
    </Group>
  );
}

/** One cookie issue; *cookieName* labels it when it's shown away from its cookie. */
export function CookieIssueCard({
  cookieName,
  issue,
}: {
  cookieName?: string;
  issue: CookieIssue;
}) {
  return (
    <IssueCard
      description={issue.description}
      fingerprint={issue.fingerprint}
      meta={cookieName && <CookieName name={cookieName} />}
      nested={!cookieName}
      recommendation={issue.recommendation}
      severity={issue.severity}
      title={issue.attribute}
    />
  );
}

interface CookiesPanelProps {
  findings: CookieFinding[];
}

export function CookiesPanel({ findings }: CookiesPanelProps) {
  if (findings.length === 0) {
    return <EmptyState>No Set-Cookie headers found on this page</EmptyState>;
  }

  return (
    <Stack gap="sm">
      {sortBySeverity(findings, (c) => worstSeverity(c.issues.map((i) => i.severity))).map(
        (cookie, idx) => (
          <Paper className="issue-card" key={idx} p="sm" radius="sm">
            <Group gap="xs" mb={6}>
              <Text fw={600} size="sm">
                <CookieName name={cookie.name} />
              </Text>
              {cookie.issues.length > 0 ? (
                <Badge color={STATUS_COLORS.warning} size="xs" variant="light">
                  {plural(cookie.issues.length, 'issue')}
                </Badge>
              ) : (
                <Badge color={STATUS_COLORS.ok} size="xs" variant="light">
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
