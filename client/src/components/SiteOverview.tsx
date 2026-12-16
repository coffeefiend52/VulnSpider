import { Group, Paper, Stack, Text, Title, UnstyledButton } from '@mantine/core';
import { useContext } from 'react';

import type { ScanData } from '../types';

import { plural } from '../utils/plural';
import { severityRank, summarizeSite, summarizeSites } from '../utils/severity';
import { VerdictContext } from '../utils/verdicts';
import { CertificatePanel } from './CertificatePanel';
import { IssueSummary } from './IssueSummary';
import { RobotsTxtPanel } from './RobotsTxtPanel';
import { SeverityBadge } from './SeverityBadge';
import { SkippedPagesPanel } from './SkippedPagesPanel';

/** How many of the worst pages to list. */
const TOP_PAGES = 5;

interface SiteOverviewProps {
  /** Names of the custom headers the scan sent, if any. */
  headerNames?: string[];
  onSelectPage: (path: string) => void;
  /** The scan is still going, so the site-wide checks may yet arrive. */
  running: boolean;
  scanData: ScanData;
  /** The address the scan started from. */
  url?: string;
}

/** The whole scan at a glance, and the checks that apply to the site rather than a page. */
export function SiteOverview({
  headerNames = [],
  onSelectPage,
  running,
  scanData,
  url,
}: SiteOverviewProps) {
  const verdicts = useContext(VerdictContext);
  const summary = summarizeSites(scanData.sites, verdicts);

  const worstPages = scanData.sites
    .map((site) => ({ path: site.path, summary: summarizeSite(site, verdicts) }))
    .filter((page) => page.summary.worst !== null)
    .sort(
      (a, b) =>
        severityRank(a.summary.worst!) - severityRank(b.summary.worst!) ||
        b.summary.total - a.summary.total,
    )
    .slice(0, TOP_PAGES);

  return (
    <Stack gap="lg" maw={900}>
      <div>
        <Title order={4}>Site overview</Title>
        <Text c="dimmed" size="sm">
          {url ? `${url} · ` : ''}
          {plural(scanData.sites.length, 'page')} scanned
        </Text>
        {headerNames.length > 0 && (
          // Results with credentials can differ from a visitor's, so say so.
          <Text c="dimmed" size="sm">
            With custom headers: {headerNames.join(', ')}
          </Text>
        )}
      </div>

      <IssueSummary summary={summary} />

      {worstPages.length > 0 && (
        <div>
          <Text fw={600} mb="xs" size="sm">
            Pages needing attention
          </Text>
          <Stack gap={6}>
            {worstPages.map(({ path, summary: page }) => (
              <UnstyledButton key={path} onClick={() => onSelectPage(path)}>
                <Paper className="overview-page" p="xs" radius="sm" withBorder>
                  <Group gap="sm" wrap="nowrap">
                    <SeverityBadge severity={page.worst!} />
                    <Text size="sm" style={{ flex: 1, wordBreak: 'break-all' }}>
                      {path}
                    </Text>
                    <Text c="dimmed" size="xs">
                      {plural(page.total, 'issue')}
                    </Text>
                  </Group>
                </Paper>
              </UnstyledButton>
            ))}
          </Stack>
        </div>
      )}

      <div>
        <Text fw={600} mb="xs" size="sm">
          Site checks
        </Text>
        <Stack gap="xs">
          <SkippedPagesPanel
            pagesNotVisited={scanData.pagesNotVisited}
            skipped={scanData.skipped}
          />
          {scanData.certificate && <CertificatePanel certificate={scanData.certificate} />}
          {scanData.robots_txt && <RobotsTxtPanel robotsTxt={scanData.robots_txt} />}
          {!scanData.certificate && !scanData.robots_txt && (
            <Text c="dimmed" size="sm">
              {running
                ? 'The TLS certificate and robots.txt checks appear when the scan finishes.'
                : "This scan didn't record TLS certificate or robots.txt checks."}
            </Text>
          )}
        </Stack>
      </div>
    </Stack>
  );
}
