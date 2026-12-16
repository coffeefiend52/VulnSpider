import { Accordion, Badge, Code, Group, Stack, Text } from '@mantine/core';

import type { SseSkippedEvent } from '../types';

import { plural } from '../utils/plural';
import { STATUS_COLORS } from '../utils/severity';

const REASON_LABELS: Record<SseSkippedEvent['reason'], string> = {
  error: 'Analysis error',
  fetch_failed: 'Failed to load',
  not_html: 'Not HTML',
  off_site: 'Redirected off-site',
  robots: 'Blocked by robots.txt',
};

const REASON_COLORS: Record<SseSkippedEvent['reason'], string> = {
  error: STATUS_COLORS.failed,
  fetch_failed: STATUS_COLORS.failed,
  not_html: STATUS_COLORS.neutral,
  off_site: STATUS_COLORS.neutral,
  robots: STATUS_COLORS.neutral,
};

interface SkippedPagesPanelProps {
  /** Links left unvisited by the page limit; null while the scan is running. */
  pagesNotVisited: null | number;
  skipped: SseSkippedEvent[];
}

export function SkippedPagesPanel({ pagesNotVisited, skipped }: SkippedPagesPanelProps) {
  const notVisited = pagesNotVisited ?? 0;
  if (skipped.length === 0 && notVisited === 0) return null;

  return (
    <Accordion radius="sm" variant="filled">
      <Accordion.Item value="skipped">
        <Accordion.Control>
          <Group gap="xs">
            <Text fw={600} size="sm">
              Not scanned
            </Text>
            {skipped.length > 0 && (
              <Badge color={STATUS_COLORS.warning} size="xs" variant="light">
                {skipped.length} skipped
              </Badge>
            )}
            {notVisited > 0 && (
              <Badge color={STATUS_COLORS.neutral} size="xs" variant="light">
                {notVisited} over limit
              </Badge>
            )}
          </Group>
        </Accordion.Control>
        <Accordion.Panel>
          <Stack gap="xs">
            {skipped.map((page) => (
              <div key={page.url}>
                <Group gap="xs" wrap="nowrap">
                  <Badge color={REASON_COLORS[page.reason]} size="xs" variant="light">
                    {REASON_LABELS[page.reason]}
                  </Badge>
                  <Code style={{ wordBreak: 'break-all' }}>{page.path}</Code>
                </Group>
                <Text c="dimmed" size="sm" style={{ wordBreak: 'break-word' }}>
                  {page.message}
                </Text>
              </div>
            ))}
            {notVisited > 0 && (
              <Text c="dimmed" size="sm">
                {plural(notVisited, 'more link')} {notVisited === 1 ? 'was' : 'were'} found but not
                visited because the page limit was reached. Raise &quot;Max pages&quot; to include{' '}
                {notVisited !== 1 ? 'them' : 'it'}.
              </Text>
            )}
          </Stack>
        </Accordion.Panel>
      </Accordion.Item>
    </Accordion>
  );
}
