import { Accordion, Badge, Group, Stack, Text } from '@mantine/core';

import type { CodeFinding, FindingType } from '../types';

import { FindingTypeIcon } from '../utils/findingIcons';
import { formatLines } from '../utils/lineRanges';
import { sortBySeverity } from '../utils/severity';
import { dismissedClass, useVerdict } from '../utils/verdicts';
import { HighlightedCode } from './HighlightedCode';
import { SeverityBadge } from './SeverityBadge';
import { VerdictBadge } from './Verdict';
import { VulnerabilityList } from './VulnerabilityList';

interface FindingCardProps {
  finding: CodeFinding;
  value: string;
}

/** The kind of code a finding is in, with its icon. */
function TypeLabel({ type }: { type: FindingType }) {
  return (
    <Group component="span" gap={4} wrap="nowrap">
      <FindingTypeIcon aria-hidden size={14} style={{ flexShrink: 0 }} type={type} />
      {type}
    </Group>
  );
}

export function FindingCard({ finding, value }: FindingCardProps) {
  const verdict = useVerdict(finding.fingerprint);
  const [top, ...others] = sortBySeverity(finding.vulnerabilities, (v) => v.severity);
  const lines = Array.isArray(finding.lines) ? finding.lines : [finding.lines];
  // Script findings' lines count within that script, not the page.
  const location = [finding.source === 'page' ? null : finding.source, formatLines(lines) || null]
    .filter(Boolean)
    .join(', ');

  return (
    <Accordion.Item
      className={['accent', `accent-${top?.severity ?? 'clean'}`, dismissedClass(verdict)]
        .join(' ')
        .trim()}
      value={value}
    >
      <Accordion.Control>
        {/* Leads with what's wrong; what and where the code is comes second. */}
        <Stack gap={2}>
          <Group gap="xs" wrap="nowrap">
            {top && <SeverityBadge severity={top.severity} />}
            <Text fw={600} lineClamp={1} size="sm">
              {top ? top.description : <TypeLabel type={finding.type} />}
            </Text>
          </Group>
          <Group gap="xs">
            <Text c="dimmed" component="div" size="xs">
              <Group gap={4} wrap="nowrap">
                {top && (
                  <>
                    <TypeLabel type={finding.type} /> ·
                  </>
                )}
                {location}
              </Group>
            </Text>
            {others.length > 0 && (
              <Badge color="gray" size="xs" variant="light">
                +{others.length} more
              </Badge>
            )}
            <VerdictBadge fingerprint={finding.fingerprint} />
          </Group>
        </Stack>
      </Accordion.Control>
      <Accordion.Panel>
        <Stack gap="sm">
          <div>
            <Text c="dimmed" fw={600} mb={4} size="xs" tt="uppercase">
              Code
            </Text>
            {/* A page finding may quote markup or an inline script. */}
            <HighlightedCode
              code={finding.content}
              language={finding.source === 'page' ? 'auto' : 'js'}
            />
          </div>
          <VulnerabilityList vulnerabilities={finding.vulnerabilities} />
        </Stack>
      </Accordion.Panel>
    </Accordion.Item>
  );
}
