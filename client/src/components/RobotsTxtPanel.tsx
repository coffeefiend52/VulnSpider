import { Accordion, Badge, Code, Group, Stack, Text } from '@mantine/core';

import type { RobotsTxtResult } from '../types';

import { plural } from '../utils/plural';
import { STATUS_COLORS } from '../utils/severity';
import { SectionLabel } from './Headings';

// The user-agent token the server's crawler matches robots.txt groups by
// (robots_utils.USER_AGENT_TOKEN).
const USER_AGENT_TOKEN = 'ai-web-crawler-security';

interface RobotsTxtPanelProps {
  robotsTxt: RobotsTxtResult;
}

function PathList({ label, paths }: { label: string; paths: string[] }) {
  if (paths.length === 0) return null;
  return (
    <div>
      <SectionLabel>{label}</SectionLabel>
      <Stack gap={2}>
        {paths.map((path, i) => (
          <Code key={i} style={{ wordBreak: 'break-all' }}>
            {path}
          </Code>
        ))}
      </Stack>
    </div>
  );
}

export function RobotsTxtPanel({ robotsTxt }: RobotsTxtPanelProps) {
  const allDisallowed = robotsTxt.rules.flatMap((r) => r.disallowed);

  return (
    <Accordion radius="sm" variant="filled">
      <Accordion.Item value="robots">
        <Accordion.Control>
          <Group gap="xs">
            <Text fw={600} size="sm">
              Robots.txt
            </Text>
            {robotsTxt.found ? (
              <Badge color={STATUS_COLORS.neutral} size="xs" variant="light">
                {plural(allDisallowed.length, 'disallowed path')}
              </Badge>
            ) : robotsTxt.unreachable ? (
              <Badge color={STATUS_COLORS.failed} size="xs" variant="light">
                Unreachable
              </Badge>
            ) : (
              <Badge color={STATUS_COLORS.neutral} size="xs" variant="light">
                Not found
              </Badge>
            )}
          </Group>
        </Accordion.Control>
        <Accordion.Panel>
          {robotsTxt.unreachable ? (
            <Text c="dimmed" size="sm">
              robots.txt couldn&apos;t be fetched: the server returned an error or didn&apos;t
              answer. The robots.txt standard treats that as disallowing the whole site, so with
              &quot;Respect robots.txt&quot; on, nothing is crawled.
            </Text>
          ) : !robotsTxt.found ? (
            <Text c="dimmed" size="sm">
              No robots.txt file was found at this origin.
            </Text>
          ) : (
            <Stack gap="xs">
              {robotsTxt.rules.map((group, i) => (
                <Stack gap={4} key={i}>
                  <Text fw={600} size="sm">
                    User-agent: <Code>{group.user_agent}</Code>
                    {group.user_agent.toLowerCase() === USER_AGENT_TOKEN && ' (this scanner)'}
                  </Text>
                  <PathList label="Disallow" paths={group.disallowed} />
                  <PathList label="Allow" paths={group.allowed} />
                </Stack>
              ))}
              <PathList label="Sitemaps" paths={robotsTxt.sitemaps} />
              {robotsTxt.crawl_delay !== null && (
                <Text size="sm">
                  Crawl-delay: <Code>{robotsTxt.crawl_delay}s</Code>
                </Text>
              )}
              {robotsTxt.raw && (
                <div>
                  <SectionLabel>Raw</SectionLabel>
                  <Code block>{robotsTxt.raw}</Code>
                </div>
              )}
            </Stack>
          )}
        </Accordion.Panel>
      </Accordion.Item>
    </Accordion>
  );
}
