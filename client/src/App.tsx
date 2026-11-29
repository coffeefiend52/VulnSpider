import { Badge, Button, Divider, Group, ScrollArea, Stack, Text, Title } from '@mantine/core';
import {
  IconCheckbox,
  IconCode,
  IconFileText,
  IconLogout,
  IconSearch,
  IconShieldCheck,
} from '@tabler/icons-react';
import { useEffect, useState } from 'react';

import './App.css';
import type { ViewMode } from './types';

import { checkSession, logout, UNAUTHORIZED_EVENT } from './api';
import { AuthPage } from './components/AuthPage';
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

function App() {
  const { loading, reset, scanData, scanProgress, selectedPath, setSelectedPath, startScan } =
    useScan();
  const [viewMode, setViewMode] = useState<ViewMode>('findings');
  const [page, setPage] = useState<Page>('scan');
  const [authState, setAuthState] = useState<AuthState>('checking');
  const [username, setUsername] = useState<null | string>(null);

  useEffect(() => {
    checkSession()
      .then((name) => {
        setUsername(name);
        setAuthState(name ? 'signed-in' : 'signed-out');
      })
      .catch(() => setAuthState('signed-out'));
    // Any API call that comes back 401 (e.g. the session expired) signs out.
    const handleUnauthorized = () => setAuthState('signed-out');
    window.addEventListener(UNAUTHORIZED_EVENT, handleUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, handleUnauthorized);
  }, []);

  const handleSignedIn = (name: string) => {
    setUsername(name);
    setAuthState('signed-in');
  };

  const handleLogout = async () => {
    await logout().catch(() => undefined);
    // Clear the previous user's results so the next sign-in starts fresh.
    reset();
    setPage('scan');
    setUsername(null);
    setAuthState('signed-out');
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

  if (authState !== 'signed-in') {
    return (
      <div className="app">
        {header}
        <main className="app-main app-main--centered">
          {authState === 'signed-out' && <AuthPage onSignedIn={handleSignedIn} />}
        </main>
      </div>
    );
  }

  if (page === 'checklist') {
    return (
      <div className="app">
        {header}
        <main className="app-main">
          <ChecklistPage />
        </main>
      </div>
    );
  }

  if (!scanData) {
    return (
      <div className="app">
        {header}
        <main className="app-main app-main--centered">
          <ScanForm loading={loading} onScan={startScan} />
        </main>
      </div>
    );
  }

  const selectedSite = scanData.sites.find((site) => site.path === selectedPath);

  if (!selectedSite) {
    return (
      <div className="app">
        {header}
        <main className="app-main app-main--centered">
          <Stack align="center" gap="md" w={480}>
            <Text c="dimmed" ta="center">
              {loading ? 'Scanning…' : 'No pages could be scanned.'}
            </Text>
            <div style={{ width: '100%' }}>
              <SkippedPagesPanel
                pagesNotVisited={scanData.pagesNotVisited}
                skipped={scanData.skipped}
              />
            </div>
            {!loading && (
              <Button leftSection={<IconSearch size={16} />} onClick={reset} variant="light">
                New Scan
              </Button>
            )}
          </Stack>
        </main>
      </div>
    );
  }

  return (
    <div className="app">
      {header}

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
            {(scanData.skipped.length > 0 || (scanData.pagesNotVisited ?? 0) > 0) && (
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
            <div className="navbar-footer-section">
              <Button
                fullWidth
                leftSection={<IconSearch size={16} />}
                onClick={reset}
                variant="light"
              >
                New Scan
              </Button>
            </div>
          </div>
        </nav>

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

          {viewMode === 'findings' ? (
            <FindingsView site={selectedSite} />
          ) : (
            <CodeView site={selectedSite} />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
