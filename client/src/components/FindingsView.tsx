import { Accordion, Alert, Anchor, SegmentedControl, Stack, Tabs, Text } from '@mantine/core';
import { IconAlertTriangle, IconInfoCircle } from '@tabler/icons-react';
import { type ReactNode, useContext, useState } from 'react';

import type { CodeFinding, FindingType, SeverityLevel, Site } from '../types';

import { plural } from '../utils/plural';
import { findingSeverity, sortBySeverity, STATUS_COLORS, summarizeSite } from '../utils/severity';
import { VerdictContext } from '../utils/verdicts';
import { CookieIssueCard, CookiesPanel } from './CookiesPanel';
import { EmptyState } from './EmptyState';
import { FindingCard } from './FindingCard';
import { HeaderCard, HeadersPanel } from './HeadersPanel';
import { IssueSummary } from './IssueSummary';
import { RulesPanel } from './RulesPanel';

type Tab = 'code' | 'cookies' | 'headers' | 'issues' | 'rules';

/** Ways to narrow the Code tab, by the kind of code the model looked at. */
const CODE_FILTERS: { label: string; matches: (type: FindingType) => boolean; value: string }[] = [
  { label: 'Scripts', matches: (t) => t.startsWith('script'), value: 'scripts' },
  { label: 'Forms', matches: (t) => t === 'form', value: 'forms' },
  { label: 'Comments', matches: (t) => t === 'comment', value: 'comments' },
  { label: 'Secrets', matches: (t) => t === 'secret', value: 'secrets' },
  { label: 'Links', matches: (t) => t === 'link', value: 'links' },
  { label: 'Packages', matches: (t) => t === 'package', value: 'packages' },
];

interface Issue {
  key: string;
  node: ReactNode;
  severity: SeverityLevel;
}

function kb(chars: number) {
  return `${Math.round(chars / 1024)} KB`;
}

/** A code finding as a card of its own, to sit among the header and cookie cards. */
function StandaloneFinding({ finding }: { finding: CodeFinding }) {
  return (
    <Accordion classNames={{ item: 'finding-accordion-item' }} variant="separated">
      <FindingCard finding={finding} value="finding" />
    </Accordion>
  );
}

interface FindingsViewProps {
  site: Site;
}

export function FindingsView({ site }: FindingsViewProps) {
  const {
    code_analysis_errors: analysisErrors,
    cookie_analysis: cookieFindings,
    header_analysis: headerFindings,
    prefilter_candidates: ruleCandidates,
    truncated_sources: truncated,
  } = site;
  const [tab, setTab] = useState<Tab>('issues');
  const [codeFilter, setCodeFilter] = useState('all');
  const summary = summarizeSite(site, useContext(VerdictContext));

  const findings = sortBySeverity(site.code_analysis, findingSeverity);
  // The model didn't see all of the code, so an empty list isn't a clean bill.
  const partlyAnalysed = analysisErrors.length > 0 || truncated.length > 0;

  // Everything with a severity, from every check, most severe first.
  const issues = sortBySeverity<Issue>(
    [
      ...findings
        .filter((f) => f.vulnerabilities.length > 0)
        .map((finding, i) => ({
          key: `code-${i}`,
          node: <StandaloneFinding finding={finding} />,
          severity: findingSeverity(finding)!,
        })),
      ...headerFindings.map((finding, i) => ({
        key: `header-${i}`,
        node: <HeaderCard finding={finding} />,
        severity: finding.severity,
      })),
      ...cookieFindings.flatMap((cookie, c) =>
        cookie.issues.map((issue, i) => ({
          key: `cookie-${c}-${i}`,
          node: <CookieIssueCard cookieName={cookie.name} issue={issue} />,
          severity: issue.severity,
        })),
      ),
    ],
    (issue) => issue.severity,
  );

  const codeFilters = CODE_FILTERS.map((filter) => ({
    ...filter,
    count: findings.filter((f) => filter.matches(f.type)).length,
  })).filter((filter) => filter.count > 0);
  const activeFilter = codeFilters.find((f) => f.value === codeFilter);
  const shownFindings = activeFilter
    ? findings.filter((f) => activeFilter.matches(f.type))
    : findings;

  return (
    <Stack gap="md">
      <IssueSummary summary={summary} />
      {analysisErrors.length > 0 && (
        <Alert
          color={STATUS_COLORS.warning}
          icon={<IconAlertTriangle size={16} />}
          title="Code analysis incomplete"
        >
          {plural(analysisErrors.length, 'item')} couldn&apos;t be scanned and may contain
          unreported vulnerabilities: {analysisErrors.map((e) => e.source).join(', ')}
        </Alert>
      )}
      {truncated.length > 0 && (
        <Alert
          color={STATUS_COLORS.neutral}
          icon={<IconInfoCircle size={16} />}
          title="Only partly analysed by the LLM"
        >
          The LLM only saw the start of{' '}
          {truncated
            .map(
              (t) =>
                `${t.source === 'page' ? 'this page' : t.source} (first ${kb(t.analyzed_chars)} of ${kb(t.total_chars)})`,
            )
            .join(', ')}
          . The rule checks covered all of it.
        </Alert>
      )}

      <Tabs className="findings-tabs" onChange={(v) => setTab((v as Tab) ?? 'issues')} value={tab}>
        <Tabs.List mb="md">
          <Tabs.Tab value="issues">Issues ({issues.length})</Tabs.Tab>
          <Tabs.Tab value="code">Code ({findings.length})</Tabs.Tab>
          <Tabs.Tab value="headers">Headers ({headerFindings.length})</Tabs.Tab>
          <Tabs.Tab value="cookies">Cookies ({cookieFindings.length})</Tabs.Tab>
          <Tabs.Tab value="rules">Rule hits ({ruleCandidates.length})</Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="issues">
          {issues.length === 0 ? (
            <EmptyState kind={partlyAnalysed ? 'partial' : 'clear'}>
              {partlyAnalysed
                ? 'No issues found in what was analysed. See the note above.'
                : 'No issues found'}
            </EmptyState>
          ) : (
            <Stack gap="sm">
              {issues.map((issue) => (
                <div key={issue.key}>{issue.node}</div>
              ))}
            </Stack>
          )}
          {ruleCandidates.length > 0 && (
            <Text c="dimmed" mt="md" size="sm" ta="center">
              Rule hits aren&apos;t listed here as they&apos;re unconfirmed.{' '}
              <Anchor component="button" onClick={() => setTab('rules')} size="sm" type="button">
                Review {plural(ruleCandidates.length, 'rule hit')}
              </Anchor>
            </Text>
          )}
        </Tabs.Panel>

        <Tabs.Panel value="code">
          {findings.length === 0 ? (
            <EmptyState kind={partlyAnalysed ? 'partial' : 'clear'}>
              {partlyAnalysed
                ? 'The model reported nothing in the code it analysed. See the note above.'
                : 'The model reported nothing in this page’s code.'}
            </EmptyState>
          ) : (
            <Stack gap="sm">
              {codeFilters.length > 1 && (
                <SegmentedControl
                  aria-label="Show code of type"
                  data={[
                    { label: `All (${findings.length})`, value: 'all' },
                    ...codeFilters.map((f) => ({
                      label: `${f.label} (${f.count})`,
                      value: f.value,
                    })),
                  ]}
                  onChange={setCodeFilter}
                  size="xs"
                  value={activeFilter ? codeFilter : 'all'}
                />
              )}
              {/* Keyed by filter, so an open card doesn't carry over to another list. */}
              <Accordion
                classNames={{ item: 'finding-accordion-item' }}
                key={codeFilter}
                variant="separated"
              >
                {shownFindings.map((finding, idx) => (
                  <FindingCard finding={finding} key={idx} value={String(idx)} />
                ))}
              </Accordion>
            </Stack>
          )}
        </Tabs.Panel>

        <Tabs.Panel value="headers">
          <HeadersPanel findings={headerFindings} />
        </Tabs.Panel>

        <Tabs.Panel value="cookies">
          <CookiesPanel findings={cookieFindings} />
        </Tabs.Panel>

        <Tabs.Panel value="rules">
          <RulesPanel candidates={ruleCandidates} />
        </Tabs.Panel>
      </Tabs>
    </Stack>
  );
}
