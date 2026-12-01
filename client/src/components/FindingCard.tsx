import { Accordion, Badge, Code, Group, Stack, Text } from '@mantine/core';

import type { CodeFinding } from '../types';

import { getTypeIcon } from '../utils/findingIcons';
import { plural } from '../utils/plural';
import { VulnerabilityList } from './VulnerabilityList';

interface FindingCardProps {
  finding: CodeFinding;
  value: string;
}

export function FindingCard({ finding, value }: FindingCardProps) {
  const vulnCount = finding.vulnerabilities.length;
  const lines = Array.isArray(finding.lines) ? finding.lines : [finding.lines];
  // Script findings' lines count within that script, not the page.
  const location = [
    finding.source === 'page' ? null : finding.source,
    lines.length > 0 ? `${lines.length === 1 ? 'line' : 'lines'} ${lines.join(', ')}` : null,
  ]
    .filter(Boolean)
    .join(', ');

  return (
    <Accordion.Item className={vulnCount > 0 ? 'has-vuln' : ''} value={value}>
      <Accordion.Control>
        <Group gap="sm">
          <Text size="sm">{getTypeIcon(finding.type)}</Text>
          <Text fw={600} size="sm">
            {finding.type}
          </Text>
          <Text c="dimmed" size="xs">
            {location}
          </Text>
          {vulnCount > 0 && (
            <Badge color="red" size="xs" variant="light">
              ⚠️ {plural(vulnCount, 'vuln')}
            </Badge>
          )}
        </Group>
      </Accordion.Control>
      <Accordion.Panel>
        <Stack gap="sm">
          <div>
            <Text c="dimmed" fw={600} mb={4} size="xs" tt="uppercase">
              Code
            </Text>
            <Code block>{finding.content}</Code>
          </div>
          <VulnerabilityList vulnerabilities={finding.vulnerabilities} />
        </Stack>
      </Accordion.Panel>
    </Accordion.Item>
  );
}
