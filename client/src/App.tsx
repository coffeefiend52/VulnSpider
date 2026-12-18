import {
  ActionIcon,
  Badge,
  Burger,
  Button,
  Card,
  Divider,
  Group,
  Loader,
  Progress,
  ScrollArea,
  SegmentedControl,
  Select,
  Stack,
  Switch,
  Text,
  Title,
  Tooltip,
} from '@mantine/core';
import {
  IconCheckbox,
  IconCode,
  IconExternalLink,
  IconFileText,
  IconLayoutDashboard,
  IconLogout,
  IconPlayerStop,
  IconSearch,
  IconShieldCheck,
} from '@tabler/icons-react';
import {
  type KeyboardEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useRef,
  useState,
} from 'react';

import './App.css';
import type { Scan, ScanData, ViewMode } from './types';

import { checkSession, logout, UNAUTHORIZED_EVENT } from './api';
import { AuthPage } from './components/AuthPage';
import { ChecklistPage } from './components/ChecklistPage';
import { CodeView } from './components/CodeView';
import { ColorSchemeToggle } from './components/ColorSchemeToggle';
import { FindingsView } from './components/FindingsView';
import { PageTitle } from './components/Headings';
import { PathCard } from './components/PathCard';
import { ScanForm } from './components/ScanForm';
import { SiteOverview } from './components/SiteOverview';
import { SkippedPagesPanel } from './components/SkippedPagesPanel';
import { useScan } from './hooks/useScan';
import { plural } from './utils/plural';
import { scanIdFromPath } from './utils/scanResults';
import {
  PAGE_STATUS_ORDER,
  pageStatus,
  type SiteIssueSummary,
  STATUS_COLORS,
  summarizeSite,
  summarizeSites,
} from './utils/severity';
import { VerdictContext } from './utils/verdicts';

type AuthState = 'checking' | 'signed-in' | 'signed-out';

type Page = 'checklist' | 'scan';

// How a scan that didn't finish normally is labelled once it's over.
const SCAN_OUTCOMES: Record<
  Scan['status'],
  { color: string; description: string; label: string } | null
> = {
  complete: null,
  failed: {
    color: STATUS_COLORS.failed,
    description: 'The scan ended with an error, so these results are partial.',
    label: 'Failed',
  },
  interrupted: {
    color: STATUS_COLORS.warning,
    description: 'The server stopped during this scan, so these results are partial.',
    label: 'Interrupted',
  },
  running: null,
  stopped: {
    color: STATUS_COLORS.warning,
    description: 'This scan was stopped before it finished, so these results are partial.',
    label: 'Stopped',
  },
};

type PageSort = 'path' | 'scan' | 'severity';

const PAGE_SORTS: { label: string; value: PageSort }[] = [
  { label: 'Most severe first', value: 'severity' },
  { label: 'Scan order', value: 'scan' },
  { label: 'Path A–Z', value: 'path' },
];

function ViewLabel({ icon: Icon, text }: { icon: typeof IconCode; text: string }) {
  return (
    <Group gap="xs" wrap="nowrap">
      <Icon aria-hidden size={16} />
      <span>{text}</span>
    </Group>
  );
}

/**
 * Arrow keys, Home and End move through the page list, opening each page as
 * it's reached, as in a list of tabs.
 */
function onPageListKeyDown(event: KeyboardEvent<HTMLDivElement>) {
  const target = event.target as HTMLElement;
  if (!target.classList.contains('path-card')) return;
  const cards = [...event.currentTarget.querySelectorAll<HTMLElement>('.path-card')];
  const index = cards.indexOf(target);
  const moves: Record<string, number> = {
    ArrowDown: index + 1,
    ArrowUp: index - 1,
    End: cards.length - 1,
    Home: 0,
  };
  if (!(event.key in moves)) return;
  event.preventDefault();
  const card = cards[Math.max(0, Math.min(cards.length - 1, moves[event.key]))];
  card.focus();
  card.click();
}

function hasSkipped(scanData: ScanData) {
  return scanData.skipped.length > 0 || (scanData.pagesNotVisited ?? 0) > 0;
}

function App() {
  const {
    following,
    lastOptions,
    loading,
    openScan,
    refreshVerdicts,
    reset,
    scanData,
    scanInfo,
    scanProgress,
    selectedPath,
    setSelectedPath,
    startScan,
    verdicts,
  } = useScan();
  const [viewMode, setViewMode] = useState<ViewMode>('findings');
  // The site overview is shown in place of the selected page.
  const [showOverview, setShowOverview] = useState(false);
  const [pageSort, setPageSort] = useState<PageSort>('severity');
  const [hideClean, setHideClean] = useState(false);
  // Narrow screens only: whether the page list is slid over the content.
  const [navOpen, setNavOpen] = useState(false);
  const [page, setPage] = useState<Page>('scan');
  const [authState, setAuthState] = useState<AuthState>('checking');
  const [username, setUsername] = useState<null | string>(null);
  // The address bar follows the scan shown (/scans/<id>) once the address
  // the app was opened at has been acted on.
  const urlReady = useRef(false);
  const scanId = scanInfo?.id ?? null;

  useEffect(() => {
    if (authState !== 'signed-in') return;
    const id = scanIdFromPath(window.location.pathname);
    if (id !== null) void openScan(id);
    urlReady.current = true;
  }, [authState, openScan]);

  useEffect(() => {
    if (!urlReady.current) return;
    const path = scanId === null ? '/' : `/scans/${scanId}`;
    if (window.location.pathname !== path) window.history.pushState(null, '', path);
  }, [scanId]);

  useEffect(() => {
    // Back/forward between scans, or back to the form (which, like New
    // Scan, stops a scan running here).
    const onPopState = () => {
      const id = scanIdFromPath(window.location.pathname);
      setPage('scan');
      if (id !== scanId) setShowOverview(false);
      if (id === null) reset();
      else if (id !== scanId) void openScan(id);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [openScan, reset, scanId]);

  const showScanPage = () => {
    // Statuses may have changed on the checklist page.
    if (page !== 'scan') refreshVerdicts();
    setPage('scan');
  };

  const handleOpenScan = (id: number) => {
    setPage('scan');
    setViewMode('findings');
    setShowOverview(false);
    void openScan(id);
  };

  // Drops everything that belongs to the signed-in user, so whoever signs in
  // next starts fresh (and a running scan stops).
  const signOutLocally = useCallback(() => {
    reset();
    setPage('scan');
    setViewMode('findings');
    setShowOverview(false);
    setUsername(null);
    setAuthState('signed-out');
  }, [reset]);

  useEffect(() => {
    checkSession()
      .then((name) => {
        setUsername(name);
        setAuthState(name ? 'signed-in' : 'signed-out');
      })
      .catch(() => setAuthState('signed-out'));
  }, []);

  useEffect(() => {
    // Any API call that comes back 401 (e.g. the session expired) signs out.
    window.addEventListener(UNAUTHORIZED_EVENT, signOutLocally);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, signOutLocally);
  }, [signOutLocally]);

  const handleSignedIn = (name: string) => {
    setUsername(name);
    setAuthState('signed-in');
  };

  const handleLogout = async () => {
    await logout().catch(() => undefined);
    signOutLocally();
  };

  // The scan results' page list is showing (or would be, on a narrow screen).
  const hasNavbar =
    authState === 'signed-in' &&
    page === 'scan' &&
    scanData !== null &&
    (loading || scanData.sites.length > 0);

  const header = (
    <header className="app-header">
      <Group gap="xs" h="100%" justify="space-between" px="md" style={{ flex: 1 }} wrap="nowrap">
        <Group gap="xs" wrap="nowrap">
          {hasNavbar && (
            // Narrow screens only: there the page list slides over the content.
            <Burger
              aria-controls="page-list"
              aria-label={navOpen ? 'Hide pages' : 'Show pages'}
              hiddenFrom="md"
              onClick={() => setNavOpen((open) => !open)}
              opened={navOpen}
              size="sm"
            />
          )}
          <IconShieldCheck aria-hidden className="app-logo" size={22} />
          <Title order={1} size="h4" visibleFrom="sm">
            Web vulnerability scanner
          </Title>
        </Group>
        <Group gap="xs" wrap="nowrap">
          {authState === 'signed-in' && (
            <>
              {/* Where you are, not something to act on, so links rather than
                filled buttons: the accent is kept for actions. */}
              <nav aria-label="Main" className="header-nav">
                <Button
                  aria-current={page === 'scan' ? 'page' : undefined}
                  className="header-link"
                  color="gray"
                  leftSection={<IconSearch size={16} />}
                  onClick={showScanPage}
                  size="sm"
                  variant="subtle"
                >
                  Scan
                </Button>
                <Button
                  aria-current={page === 'checklist' ? 'page' : undefined}
                  className="header-link"
                  color="gray"
                  leftSection={<IconCheckbox size={16} />}
                  onClick={() => setPage('checklist')}
                  size="sm"
                  variant="subtle"
                >
                  Checklist
                </Button>
              </nav>
              <Divider orientation="vertical" visibleFrom="sm" />
              <Text c="dimmed" size="sm" visibleFrom="sm">
                {username}
              </Text>
              <Button
                aria-label="Sign out"
                className="header-link"
                color="gray"
                leftSection={<IconLogout size={16} />}
                onClick={() => void handleLogout()}
                size="sm"
                variant="subtle"
              >
                Sign out
              </Button>
            </>
          )}
          <ColorSchemeToggle />
        </Group>
      </Group>
    </header>
  );

  const shell = (content: ReactNode) => (
    <div className="app">
      {header}
      {/* Indeterminate: a crawl often stops well short of max_pages. */}
      {loading && (
        <Progress
          animated
          aria-label="Scan in progress"
          className="scan-progress"
          radius={0}
          size="xs"
          striped
          value={100}
        />
      )}
      {content}
    </div>
  );

  // A scan followed from elsewhere can't be stopped from here; New Scan
  // just stops following it.
  const stoppable = loading && !following;

  const resetButton = (fullWidth: boolean) => (
    <Button
      fullWidth={fullWidth}
      leftSection={stoppable ? <IconPlayerStop size={16} /> : <IconSearch size={16} />}
      onClick={() => {
        setShowOverview(false);
        reset();
      }}
      // Starting a new scan is the sidebar's main action; stopping isn't
      // something to draw the eye to.
      variant={stoppable ? 'default' : 'filled'}
    >
      {stoppable ? 'Stop scan' : 'New scan'}
    </Button>
  );

  if (authState !== 'signed-in') {
    return shell(
      <main className="app-main app-main--centered">
        {authState === 'signed-out' && <AuthPage onSignedIn={handleSignedIn} />}
      </main>,
    );
  }

  if (page === 'checklist') {
    return shell(
      <main className="app-main">
        <ChecklistPage onOpenScan={handleOpenScan} />
      </main>,
    );
  }

  if (!scanData && scanInfo) {
    return shell(
      <main className="app-main app-main--centered">
        <Group gap="xs">
          <Loader size="sm" />
          <Text c="dimmed">Loading scan…</Text>
        </Group>
      </main>,
    );
  }

  if (!scanData) {
    return shell(
      <main className="app-main app-main--centered">
        <ScanForm initialOptions={lastOptions} onScan={startScan} />
      </main>,
    );
  }

  const selectedSite = showOverview
    ? undefined
    : scanData.sites.find((site) => site.path === selectedPath);
  const outcome = scanInfo?.status ? SCAN_OUTCOMES[scanInfo.status] : null;

  const pages = scanData.sites.map((site) => ({ site, summary: summarizeSite(site, verdicts) }));
  const statusRank = (summary: SiteIssueSummary) => PAGE_STATUS_ORDER.indexOf(pageStatus(summary));
  const listedPages = pages
    .filter(({ summary }) => !hideClean || pageStatus(summary) !== 'clean')
    .sort((a, b) =>
      pageSort === 'severity'
        ? statusRank(a.summary) - statusRank(b.summary) || b.summary.total - a.summary.total
        : pageSort === 'path'
          ? a.site.path.localeCompare(b.site.path)
          : 0,
    );
  const scanTotal = summarizeSites(scanData.sites, verdicts);

  const selectPage = (path: string) => {
    setShowOverview(false);
    setSelectedPath(path);
    setNavOpen(false);
  };

  const selectOverview = () => {
    setShowOverview(true);
    setNavOpen(false);
  };

  const headersInUse = (lastOptions?.headers ?? []).map((row) => row.name.trim()).filter(Boolean);

  let pageUrl: null | string = null;
  try {
    pageUrl = lastOptions?.url ? new URL(selectedPath, lastOptions.url).href : null;
  } catch {
    // Not a URL the browser can open, so there's no link.
  }

  if (!loading && scanData.sites.length === 0) {
    return shell(
      <main className="app-main app-main--centered">
        <Stack align="center" gap="md" w={480}>
          <Text c="dimmed" ta="center">
            {scanInfo && !scanInfo.resultsStored
              ? "This scan was saved before scan results were kept, so there's nothing to show. Its findings are on the checklist."
              : 'No pages could be scanned.'}
          </Text>
          <div style={{ width: '100%' }}>
            <SkippedPagesPanel
              pagesNotVisited={scanData.pagesNotVisited}
              skipped={scanData.skipped}
            />
          </div>
          {resetButton(false)}
        </Stack>
      </main>,
    );
  }

  return shell(
    <VerdictContext value={verdicts}>
      <div className="app-body">
        <div
          aria-hidden
          className={`app-navbar-backdrop ${navOpen ? 'open' : ''}`}
          onClick={() => setNavOpen(false)}
        />
        <nav
          aria-label="Scanned pages"
          className={`app-navbar ${navOpen ? 'open' : ''}`}
          id="page-list"
          onKeyDown={(e) => {
            if (e.key === 'Escape') setNavOpen(false);
          }}
        >
          <div className="navbar-title">
            <Group gap="xs" justify="space-between">
              <Text fw={600} size="sm">
                Scanned pages
              </Text>
              {loading ? (
                <Text c="dimmed" size="xs">
                  {scanProgress} scanned…
                </Text>
              ) : (
                outcome && (
                  <Tooltip label={outcome.description} multiline w={260}>
                    <Badge color={outcome.color} size="xs" variant="light">
                      {outcome.label}
                    </Badge>
                  </Tooltip>
                )
              )}
            </Group>
            {following && (
              <Text c="dimmed" mt="xxs" size="xs">
                Running elsewhere; new pages appear as they&apos;re saved.
              </Text>
            )}
          </div>

          <ScrollArea className="navbar-scroll">
            <Stack gap="xs" onKeyDown={onPageListKeyDown} p="sm">
              <Card
                aria-current={showOverview ? 'page' : undefined}
                className={`path-card accent accent-brand ${showOverview ? 'selected' : ''}`}
                component="button"
                onClick={selectOverview}
                padding="sm"
                radius="md"
                type="button"
              >
                <Group gap="xs" wrap="nowrap">
                  <IconLayoutDashboard size={14} style={{ flexShrink: 0 }} />
                  <Text fw={600} size="sm">
                    Site overview
                  </Text>
                </Group>
                <Text c="dimmed" size="xs">
                  {plural(scanTotal.total, 'issue')} across {plural(scanData.sites.length, 'page')}
                  {hasSkipped(scanData) ? ', some not scanned' : ''}
                </Text>
              </Card>

              {scanData.sites.length > 0 && (
                <Group gap="xs" justify="space-between" wrap="nowrap">
                  <Select
                    allowDeselect={false}
                    aria-label="Sort pages"
                    data={PAGE_SORTS}
                    onChange={(v) => setPageSort((v as PageSort) ?? 'severity')}
                    size="xs"
                    value={pageSort}
                    w={150}
                  />
                  <Switch
                    checked={hideClean}
                    label="Hide clean"
                    onChange={(e) => setHideClean(e.currentTarget.checked)}
                    size="xs"
                  />
                </Group>
              )}

              {scanData.sites.length === 0 && (
                <Group gap="xs" justify="center" py="md">
                  <Loader size="xs" />
                  <Text c="dimmed" size="sm">
                    Waiting for the first page…
                  </Text>
                </Group>
              )}
              {scanData.sites.length > 0 && listedPages.length === 0 && (
                <Text c="dimmed" py="md" size="sm" ta="center">
                  Nothing was found on any page.
                </Text>
              )}
              {listedPages.map(({ site, summary }) => (
                <PathCard
                  isSelected={!showOverview && selectedPath === site.path}
                  key={site.path}
                  onClick={() => selectPage(site.path)}
                  site={site}
                  summary={summary}
                />
              ))}
            </Stack>
          </ScrollArea>

          <div className="navbar-footer">
            <Divider />
            <div className="navbar-footer-section">{resetButton(true)}</div>
          </div>
        </nav>

        {showOverview ? (
          <main className="app-main">
            <SiteOverview
              headerNames={headersInUse}
              onSelectPage={selectPage}
              running={loading}
              scanData={scanData}
              url={lastOptions?.url}
            />
          </main>
        ) : selectedSite ? (
          <main className={`app-main ${viewMode === 'code' ? 'app-main--fill' : ''}`}>
            <Group className="content-header" justify="space-between" mb="md" wrap="nowrap">
              <Group gap="xxs" style={{ flex: 1, minWidth: 0 }} wrap="nowrap">
                {/* One line however long the path; the whole of it on hover. */}
                <Tooltip label={selectedPath} multiline openDelay={400} w={480}>
                  <PageTitle lineClamp={1} style={{ wordBreak: 'break-all' }}>
                    {selectedPath}
                  </PageTitle>
                </Tooltip>
                {pageUrl && (
                  <Tooltip label="Open this page in a new tab">
                    <ActionIcon
                      aria-label="Open this page in a new tab"
                      component="a"
                      href={pageUrl}
                      rel="noopener noreferrer"
                      size="sm"
                      target="_blank"
                      variant="subtle"
                    >
                      <IconExternalLink size={16} />
                    </ActionIcon>
                  </Tooltip>
                )}
              </Group>
              <SegmentedControl
                aria-label="View"
                data={[
                  { label: <ViewLabel icon={IconFileText} text="Findings" />, value: 'findings' },
                  { label: <ViewLabel icon={IconCode} text="Code view" />, value: 'code' },
                ]}
                onChange={(v) => setViewMode(v as ViewMode)}
                value={viewMode}
              />
            </Group>

            {/* Keyed by page, so open findings and the selected line don't carry over. */}
            {viewMode === 'findings' ? (
              <FindingsView key={selectedSite.path} site={selectedSite} />
            ) : (
              <CodeView key={selectedSite.path} site={selectedSite} />
            )}
          </main>
        ) : (
          // Scanning, no page finished yet: each is fetched and analysed by the
          // model before it's sent, which can take a while for the first one.
          <main className="app-main app-main--centered">
            <Stack align="center" gap="xs" maw={420}>
              <Loader />
              <Text fw={600} ta="center">
                Scanning {lastOptions?.url}
              </Text>
              <Text c="dimmed" size="sm" ta="center">
                Each page is analysed by the model before it appears, so the first one can take a
                minute. Pages show up on the left as they finish.
              </Text>
            </Stack>
          </main>
        )}
      </div>
    </VerdictContext>,
  );
}

export default App;
