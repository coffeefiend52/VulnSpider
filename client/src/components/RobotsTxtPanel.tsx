import { Accordion, Badge, Code, Group, Stack, Text } from '@mantine/core';

import type { RobotsTxtResult } from '../types';

interface RobotsTxtPanelProps {
  robotsTxt: RobotsTxtResult;
}

export function RobotsTxtPanel({ robotsTxt }: RobotsTxtPanelProps) {
  const allDisallowed = robotsTxt.rules.flatMap((r) => r.disallowed);
  const wildcardRule = robotsTxt.rules.find((r) => r.user_agent === '*');
  const wildcardDisallowed = wildcardRule?.disallowed ?? [];

  return (
    <Accordion radius="sm" variant="filled">
      <Accordion.Item value="robots">
        <Accordion.Control>
          <Group gap="xs">
            <Text fw={600} size="sm">
              Robots.txt
            </Text>
            {robotsTxt.found ? (
              <Badge color="orange" size="xs" variant="light">
                {allDisallowed.length} disallowed path{allDisallowed.length !== 1 ? 's' : ''}
              </Badge>
            ) : robotsTxt.unreachable ? (
              <Badge color="red" size="xs" variant="light">
                Unreachable
              </Badge>
            ) : (
              <Badge color="gray" size="xs" variant="light">
                Not found
              </Badge>
            )}
          </Group>
        </Accordion.Control>
        <Accordion.Panel>
          {robotsTxt.unreachable ? (
            <Text c="dimmed" size="xs">
              robots.txt couldn&apos;t be fetched: the server returned an error or didn&apos;t
              answer. The robots.txt standard treats that as disallowing the whole site, so with
              &quot;Respect robots.txt&quot; on, nothing is crawled.
            </Text>
          ) : !robotsTxt.found ? (
            <Text c="dimmed" size="xs">
              No robots.txt file was found at this origin.
            </Text>
          ) : (
            <Stack gap="xs">
              {wildcardDisallowed.length > 0 && (
                <div>
                  <Text c="dimmed" fw={600} mb={4} size="xs" tt="uppercase">
                    Disallowed (* agent)
                  </Text>
                  <Stack gap={2}>
                    {wildcardDisallowed.map((path, i) => (
                      <Code block={false} key={i}>
                        {path}
                      </Code>
                    ))}
                  </Stack>
                </div>
              )}
              {robotsTxt.sitemaps.length > 0 && (
                <div>
                  <Text c="dimmed" fw={600} mb={4} size="xs" tt="uppercase">
                    Sitemaps
                  </Text>
                  <Stack gap={2}>
                    {robotsTxt.sitemaps.map((s, i) => (
                      <Code block={false} key={i}>
                        {s}
                      </Code>
                    ))}
                  </Stack>
                </div>
              )}
              {robotsTxt.crawl_delay !== null && (
                <Text size="xs">
                  Crawl-delay: <Code>{robotsTxt.crawl_delay}s</Code>
                </Text>
              )}
              {robotsTxt.raw && (
                <div>
                  <Text c="dimmed" fw={600} mb={4} size="xs" tt="uppercase">
                    Raw
                  </Text>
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
