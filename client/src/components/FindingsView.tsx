import { Accordion, Alert, Tabs, Text } from '@mantine/core';
import { IconAlertTriangle, IconInfoCircle } from '@tabler/icons-react';

import type {
  CodeAnalysisError,
  CodeFinding,
  CookieFinding,
  FindingTabKey,
  HeaderFinding,
  PrefilterCandidate,
  Site,
  TruncatedSource,
} from '../types';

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
  const headerFindings: HeaderFinding[] = site.header_analysis ?? [];
  const cookieFindings: CookieFinding[] = site.cookie_analysis ?? [];
  const analysisErrors: CodeAnalysisError[] = site.code_analysis_errors ?? [];
  const ruleCandidates: PrefilterCandidate[] = site.prefilter_candidates ?? [];
  const truncated: TruncatedSource[] = site.truncated_sources ?? [];

  const groupedFindings: Record<FindingTabKey, CodeFinding[]> = {
    all: site.code_analysis,
    comments: site.code_analysis.filter((f) => f.type === 'comment'),
    forms: site.code_analysis.filter((f) => f.type === 'form'),
    scripts: site.code_analysis.filter((f) => f.type.startsWith('script')),
    secrets: site.code_analysis.filter((f) => f.type === 'secret'),
    vulnerabilities: site.code_analysis.filter((f) => f.vulnerabilities.length > 0),
  };

  return (
    <>
      {analysisErrors.length > 0 && (
        <Alert
          color="yellow"
          icon={<IconAlertTriangle size={16} />}
          mb="md"
          title="Code analysis incomplete"
        >
          {analysisErrors.length} item{analysisErrors.length !== 1 ? 's' : ''} couldn't be scanned
          and may contain unreported vulnerabilities:{' '}
          {analysisErrors.map((e) => e.source).join(', ')}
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
            ([key, findings]) => (
              <Tabs.Tab key={key} value={key}>
                {key.charAt(0).toUpperCase() + key.slice(1)} ({findings.length})
              </Tabs.Tab>
            ),
          )}
          <Tabs.Tab value="headers">Headers ({headerFindings.length})</Tabs.Tab>
          <Tabs.Tab value="cookies">Cookies ({cookieFindings.length})</Tabs.Tab>
          <Tabs.Tab value="rules">Rule hits ({ruleCandidates.length})</Tabs.Tab>
        </Tabs.List>

        {(Object.entries(groupedFindings) as [FindingTabKey, CodeFinding[]][]).map(
          ([key, findings]) => (
            <Tabs.Panel key={key} value={key}>
              {findings.length === 0 ? (
                <Text c="dimmed" mt="xl" ta="center">
                  ✅ No {key} found
                </Text>
              ) : (
                <Accordion classNames={{ item: 'finding-accordion-item' }} variant="separated">
                  {findings.map((finding, idx) => (
                    <FindingCard finding={finding} idx={idx} key={idx} />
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
