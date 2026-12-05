import { Divider, Group, ScrollArea, Stack, Text } from '@mantine/core';
import { useMemo, useState } from 'react';

import type { CodeFinding, Site } from '../types';

import { highlightLines } from '../utils/highlight';
import { plural } from '../utils/plural';
import { HighlightedCode, HighlightedLine } from './HighlightedCode';
import { VulnerabilityList } from './VulnerabilityList';

interface CodeViewProps {
  site: Site;
}

/** The server sends the page as base64 of its UTF-8 bytes; atob alone would garble non-ASCII. */
function decodeBase64Utf8(encoded: string): string {
  const bytes = Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function findingLines(finding: CodeFinding): number[] {
  return Array.isArray(finding.lines) ? finding.lines : [finding.lines];
}

export function CodeView({ site }: CodeViewProps) {
  const [selectedLine, setSelectedLine] = useState<null | number>(null);

  // Highlighted as a whole, so multi-line comments and <script> blocks are
  // coloured correctly, then shown line by line.
  const lines = useMemo(
    () => highlightLines(decodeBase64Utf8(site.html_content), 'html'),
    [site.html_content],
  );

  // Only findings in the page's own HTML have line numbers in this source;
  // script findings count lines within their script.
  const { lineToFindings, scriptFindingCount } = useMemo(() => {
    const byLine = new Map<number, CodeFinding[]>();
    let inScripts = 0;
    for (const finding of site.code_analysis) {
      if (finding.source !== 'page') {
        inScripts++;
        continue;
      }
      for (const line of findingLines(finding)) {
        byLine.set(line, [...(byLine.get(line) ?? []), finding]);
      }
    }
    return { lineToFindings: byLine, scriptFindingCount: inScripts };
  }, [site.code_analysis]);

  const selectedFindings = selectedLine === null ? [] : (lineToFindings.get(selectedLine) ?? []);

  return (
    <div className="code-view-container">
      <div className="code-panel">
        <Group className="code-panel-header" justify="space-between" px="md" py="sm">
          <Text fw={600} size="sm">
            Source Code
          </Text>
          <Text c="dimmed" size="xs">
            {plural(lines.length, 'line')}
          </Text>
        </Group>
        <ScrollArea className="code-scroll">
          <pre className="code-display">
            {lines.map((segments, idx) => {
              const lineNum = idx + 1;
              const findings = lineToFindings.get(lineNum);
              const hasVuln = findings?.some((f) => f.vulnerabilities.length > 0);
              const classes = ['code-line'];
              if (findings) classes.push('has-finding');
              if (hasVuln) classes.push('has-vuln');
              if (findings && lineNum === selectedLine) classes.push('selected');
              return (
                <div
                  className={classes.join(' ')}
                  key={idx}
                  onClick={findings ? () => setSelectedLine(lineNum) : undefined}
                >
                  <span className="line-number">{lineNum}</span>
                  <span className="line-content">
                    <HighlightedLine segments={segments} />
                  </span>
                </div>
              );
            })}
          </pre>
        </ScrollArea>
      </div>

      <div className="details-panel">
        <Text fw={600} mb="sm" size="sm">
          Finding Details
        </Text>
        <Divider mb="sm" />
        {selectedFindings.length > 0 ? (
          <Stack gap="lg">
            {selectedFindings.map((finding, i) => (
              <Stack gap="sm" key={i}>
                <div>
                  <Text c="dimmed" fw={600} mb={4} size="xs" tt="uppercase">
                    {finding.type}
                  </Text>
                  <HighlightedCode code={finding.content} language="auto" />
                </div>
                <VulnerabilityList vulnerabilities={finding.vulnerabilities} />
              </Stack>
            ))}
          </Stack>
        ) : (
          <Text c="dimmed" size="sm" ta="center">
            Click on a highlighted line to see details
          </Text>
        )}
        {scriptFindingCount > 0 && (
          <Text c="dimmed" mt="md" size="xs" ta="center">
            {plural(scriptFindingCount, 'finding')} in linked scripts{' '}
            {scriptFindingCount === 1 ? 'is' : 'are'} listed in the Findings view.
          </Text>
        )}
      </div>
    </div>
  );
}
