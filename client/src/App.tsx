import {
  Badge,
  Button,
  Divider,
  Group,
  Loader,
  Progress,
  ScrollArea,
  Stack,
  Text,
  Title,
} from '@mantine/core';
import {
  IconCheckbox,
  IconCode,
  IconFileText,
  IconLogout,
  IconPlayerStop,
  IconSearch,
  IconShieldCheck,
} from '@tabler/icons-react';
import { type ReactNode, useCallback, useEffect, useState } from 'react';

import './App.css';
import type { ScanData, ViewMode } from './types';

import { checkSession, logout, UNAUTHORIZED_EVENT } from './api';
import { AuthPage } from './components/AuthPage';
import { CertificatePanel } from './components/CertificatePanel';
import { ChecklistPage } from './components/ChecklistPage';
import { CodeView } from './components/CodeView';
import { FindingsView } from './components/FindingsView';
import { OverallStats } from './components/OverallStats';
import { PathCard } from './components/PathCard';
import { RobotsTxtPanel } from './components/RobotsTxtPanel';
import { ScanForm } from './components/ScanForm';
import { SkippedPagesPanel } from './components/SkippedPagesPanel';
import { useScan } from './hooks/useScan';

type AuthState = 'checking' | 'signed-in' | 'signed-out';

type Page = 'checklist' | 'scan';

function hasSkipped(scanData: ScanData) {
  return scanData.skipped.length > 0 || (scanData.pagesNotVisited ?? 0) > 0;
}

function App() {
  const {
    lastOptions,
    loading,
    reset,
    scanData,
    scanProgress,
    selectedPath,
    setSelectedPath,
    startScan,
  } = useScan();
  const [viewMode, setViewMode] = useState<ViewMode>('findings');
  const [page, setPage] = useState<Page>('scan');
  const [authState, setAuthState] = useState<AuthState>('checking');
  const [username, setUsername] = useState<null | string>(null);

  // Drops everything that belongs to the signed-in user, so whoever signs in
  // next starts fresh (and a running scan stops).
  const signOutLocally = useCallback(() => {
    reset();
    setPage('scan');
    setViewMode('findings');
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

  const header = (
    <header className="app-header">
      <Group gap="xs" h="100%" justify="space-between" px="md" style={{ flex: 1 }} wrap="nowrap">
        <Group gap="xs">
          <IconShieldCheck size={24} />
          <Title order={3}>Web Vulnerability Scanner</Title>
        </Group>
        {authState === 'signed-in' && (
          <Group gap="xs">
            <Text c="dimmed" size="sm">
              {username}
            </Text>
            <Button
              leftSection={<IconSearch size={16} />}
              onClick={() => setPage('scan')}
              size="sm"
              variant={page === 'scan' ? 'filled' : 'light'}
            >
              Scan
            </Button>
            <Button
              leftSection={<IconCheckbox size={16} />}
              onClick={() => setPage('checklist')}
              size="sm"
              variant={page === 'checklist' ? 'filled' : 'light'}
            >
              Checklist
            </Button>
            <Button
              aria-label="Sign out"
              leftSection={<IconLogout size={16} />}
              onClick={() => void handleLogout()}
              size="sm"
              variant="subtle"
            >
              Sign out
            </Button>
          </Group>
        )}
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

  const resetButton = (fullWidth: boolean) => (
    <Button
      fullWidth={fullWidth}
      leftSection={loading ? <IconPlayerStop size={16} /> : <IconSearch size={16} />}
      onClick={reset}
      variant="light"
    >
      {loading ? 'Stop scan' : 'New Scan'}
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
        <ChecklistPage />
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

  const selectedSite = scanData.sites.find((site) => site.path === selectedPath);

  if (!loading && scanData.sites.length === 0) {
    return shell(
      <main className="app-main app-main--centered">
        <Stack align="center" gap="md" w={480}>
          <Text c="dimmed" ta="center">
            No pages could be scanned.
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
    <div className="app-body">
      <nav className="app-navbar">
        <div className="navbar-title">
          <Group gap="xs" justify="space-between">
            <Text fw={600} size="sm">
              Scanned Pages
            </Text>
            {loading && (
              <Badge color="blue" size="xs" variant="light">
                {scanProgress} scanned…
              </Badge>
            )}
          </Group>
        </div>

        <ScrollArea className="navbar-scroll">
          <Stack gap="xs" p="sm">
            {scanData.sites.length === 0 && (
              <Group gap="xs" justify="center" py="md">
                <Loader size="xs" />
                <Text c="dimmed" size="sm">
                  Waiting for the first page…
                </Text>
              </Group>
            )}
            {scanData.sites.map((site) => (
              <PathCard
                isSelected={selectedPath === site.path}
                key={site.path}
                onClick={() => setSelectedPath(site.path)}
                site={site}
              />
            ))}
          </Stack>
        </ScrollArea>

        <div className="navbar-footer">
          {hasSkipped(scanData) && (
            <>
              <Divider />
              <div className="navbar-footer-section">
                <SkippedPagesPanel
                  pagesNotVisited={scanData.pagesNotVisited}
                  skipped={scanData.skipped}
                />
              </div>
            </>
          )}
          {scanData.certificate && (
            <>
              <Divider />
              <div className="navbar-footer-section">
                <CertificatePanel certificate={scanData.certificate} />
              </div>
            </>
          )}
          {scanData.robots_txt && (
            <>
              <Divider />
              <div className="navbar-footer-section">
                <RobotsTxtPanel robotsTxt={scanData.robots_txt} />
              </div>
            </>
          )}
          <Divider />
          <div className="navbar-footer-section">
            <Text fw={600} mb="xs" size="sm">
              Overall Statistics
            </Text>
            <OverallStats scanData={scanData} />
          </div>
          <Divider />
          <div className="navbar-footer-section">{resetButton(true)}</div>
        </div>
      </nav>

      {selectedSite ? (
        <main className="app-main">
          <Group className="content-header" justify="space-between" mb="md">
            <Title order={4}>{selectedPath}</Title>
            <Group gap="xs">
              <Button
                leftSection={<IconFileText size={16} />}
                onClick={() => setViewMode('findings')}
                size="sm"
                variant={viewMode === 'findings' ? 'filled' : 'light'}
              >
                Findings
              </Button>
              <Button
                leftSection={<IconCode size={16} />}
                onClick={() => setViewMode('code')}
                size="sm"
                variant={viewMode === 'code' ? 'filled' : 'light'}
              >
                Code View
              </Button>
            </Group>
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
    </div>,
  );
}

export default App;
