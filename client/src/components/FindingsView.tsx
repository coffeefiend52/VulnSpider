import { Accordion, Alert, Tabs, Text } from '@mantine/core';
import { IconAlertTriangle, IconInfoCircle } from '@tabler/icons-react';

import type { CodeFinding, FindingTabKey, Site } from '../types';

import { plural } from '../utils/plural';
import { findingSeverity, sortBySeverity } from '../utils/severity';
import { CookiesPanel } from './CookiesPanel';
import { FindingCard } from './FindingCard';
import { HeadersPanel } from './HeadersPanel';
import { RulesPanel } from './RulesPanel';

function kb(chars: number) {
  return `${Math.round(chars / 1024)} KB`;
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

  const findings = sortBySeverity(site.code_analysis, findingSeverity);
  const groupedFindings: Record<FindingTabKey, CodeFinding[]> = {
    all: findings,
    comments: findings.filter((f) => f.type === 'comment'),
    forms: findings.filter((f) => f.type === 'form'),
    scripts: findings.filter((f) => f.type.startsWith('script')),
    secrets: findings.filter((f) => f.type === 'secret'),
    vulnerabilities: findings.filter((f) => f.vulnerabilities.length > 0),
  };
  // The model didn't see all of the code, so an empty tab isn't a clean bill.
  const partlyAnalysed = analysisErrors.length > 0 || truncated.length > 0;

  return (
    <>
      {analysisErrors.length > 0 && (
        <Alert
          color="yellow"
          icon={<IconAlertTriangle size={16} />}
          mb="md"
          title="Code analysis incomplete"
        >
          {plural(analysisErrors.length, 'item')} couldn&apos;t be scanned and may contain
          unreported vulnerabilities: {analysisErrors.map((e) => e.source).join(', ')}
        </Alert>
      )}
      {truncated.length > 0 && (
        <Alert
          color="blue"
          icon={<IconInfoCircle size={16} />}
          mb="md"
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
      <Tabs className="findings-tabs" defaultValue="all">
        <Tabs.List mb="md">
          {(Object.entries(groupedFindings) as [FindingTabKey, CodeFinding[]][]).map(
            ([key, tabFindings]) => (
              <Tabs.Tab key={key} value={key}>
                {key.charAt(0).toUpperCase() + key.slice(1)} ({tabFindings.length})
              </Tabs.Tab>
            ),
          )}
          <Tabs.Tab value="headers">Headers ({headerFindings.length})</Tabs.Tab>
          <Tabs.Tab value="cookies">Cookies ({cookieFindings.length})</Tabs.Tab>
          <Tabs.Tab value="rules">Rule hits ({ruleCandidates.length})</Tabs.Tab>
        </Tabs.List>

        {(Object.entries(groupedFindings) as [FindingTabKey, CodeFinding[]][]).map(
          ([key, tabFindings]) => (
            <Tabs.Panel key={key} value={key}>
              {tabFindings.length === 0 ? (
                <Text c="dimmed" mt="xl" ta="center">
                  {partlyAnalysed
                    ? `No ${key} found in the code that was analysed. See the note above.`
                    : `✅ No ${key} found`}
                </Text>
              ) : (
                <Accordion classNames={{ item: 'finding-accordion-item' }} variant="separated">
                  {tabFindings.map((finding, idx) => (
                    <FindingCard finding={finding} key={idx} value={String(idx)} />
                  ))}
                </Accordion>
              )}
            </Tabs.Panel>
          ),
        )}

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
    </>
  );
}
