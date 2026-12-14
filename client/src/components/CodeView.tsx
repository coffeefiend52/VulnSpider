import { ActionIcon, Divider, Group, ScrollArea, Stack, Text, Tooltip } from '@mantine/core';
import { IconChevronDown, IconChevronUp } from '@tabler/icons-react';
import { type KeyboardEvent, useEffect, useMemo, useRef, useState } from 'react';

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
  const lineRefs = useRef(new Map<number, HTMLDivElement>());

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

  // Lines with findings, top to bottom, for stepping through them.
  const findingLineNumbers = useMemo(
    () => [...lineToFindings.keys()].filter((n) => n <= lines.length).sort((a, b) => a - b),
    [lineToFindings, lines.length],
  );
  const position = selectedLine === null ? -1 : findingLineNumbers.indexOf(selectedLine);

  useEffect(() => {
    if (selectedLine === null) return;
    // Not in jsdom.
    lineRefs.current.get(selectedLine)?.scrollIntoView?.({ behavior: 'smooth', block: 'center' });
  }, [selectedLine]);

  const step = (by: -1 | 1) => {
    if (findingLineNumbers.length === 0) return;
    const next =
      position === -1
        ? by === 1
          ? 0
          : findingLineNumbers.length - 1
        : (position + by + findingLineNumbers.length) % findingLineNumbers.length;
    setSelectedLine(findingLineNumbers[next]);
  };

  const hasVuln = (lineNum: number) =>
    lineToFindings.get(lineNum)?.some((f) => f.vulnerabilities.length > 0) ?? false;

  const onLineKeyDown = (event: KeyboardEvent, lineNum: number) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      setSelectedLine(lineNum);
    }
  };

  const selectedFindings = selectedLine === null ? [] : (lineToFindings.get(selectedLine) ?? []);

  return (
    <div className="code-view-container">
      <div className="code-panel">
        <Group className="code-panel-header" justify="space-between" px="md" py="sm">
          <Text fw={600} size="sm">
            Source Code
          </Text>
          <Group gap="xs">
            {findingLineNumbers.length > 0 && (
              <>
                <Text aria-live="polite" c="dimmed" size="xs">
                  {position === -1
                    ? plural(findingLineNumbers.length, 'line') + ' with findings'
                    : `Line ${selectedLine}: ${position + 1} of ${findingLineNumbers.length}`}
                </Text>
                <Tooltip label="Previous finding">
                  <ActionIcon
                    aria-label="Previous finding"
                    onClick={() => step(-1)}
                    size="sm"
                    variant="subtle"
                  >
                    <IconChevronUp size={16} />
                  </ActionIcon>
                </Tooltip>
                <Tooltip label="Next finding">
                  <ActionIcon
                    aria-label="Next finding"
                    onClick={() => step(1)}
                    size="sm"
                    variant="subtle"
                  >
                    <IconChevronDown size={16} />
                  </ActionIcon>
                </Tooltip>
              </>
            )}
            <Text c="dimmed" size="xs">
              {plural(lines.length, 'line')}
            </Text>
          </Group>
        </Group>
        <div className="code-body">
          <ScrollArea className="code-scroll">
            <pre className="code-display">
              {lines.map((segments, idx) => {
                const lineNum = idx + 1;
                const findings = lineToFindings.get(lineNum);
                const classes = ['code-line'];
                if (findings) classes.push('has-finding');
                if (findings && hasVuln(lineNum)) classes.push('has-vuln');
                if (findings && lineNum === selectedLine) classes.push('selected');
                return (
                  <div
                    className={classes.join(' ')}
                    key={idx}
                    ref={(el) => {
                      if (el) lineRefs.current.set(lineNum, el);
                      else lineRefs.current.delete(lineNum);
                    }}
                    {...(findings && {
                      'aria-label': `Line ${lineNum}: ${plural(findings.length, 'finding')}`,
                      'aria-pressed': lineNum === selectedLine,
                      onClick: () => setSelectedLine(lineNum),
                      onKeyDown: (e: KeyboardEvent) => onLineKeyDown(e, lineNum),
                      role: 'button',
                      tabIndex: 0,
                    })}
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
          {/* Where the findings are in the whole page, like an editor's scrollbar marks. */}
          {findingLineNumbers.length > 0 && (
            <div aria-label="Findings in this page" className="code-ruler" role="group">
              {findingLineNumbers.map((lineNum) => (
                <button
                  aria-label={`Go to line ${lineNum}`}
                  className={[
                    'code-ruler-mark',
                    hasVuln(lineNum) ? 'has-vuln' : '',
                    lineNum === selectedLine ? 'selected' : '',
                  ]
                    .filter(Boolean)
                    .join(' ')}
                  key={lineNum}
                  onClick={() => setSelectedLine(lineNum)}
                  style={{ top: `${((lineNum - 1) / lines.length) * 100}%` }}
                  tabIndex={-1}
                  type="button"
                />
              ))}
            </div>
          )}
        </div>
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
            {findingLineNumbers.length > 0
              ? 'Select a highlighted line, or step through them with the arrows above, to see its findings.'
              : 'No findings are marked in this page’s own HTML.'}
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
