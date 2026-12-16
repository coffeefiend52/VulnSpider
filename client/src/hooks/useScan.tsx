import { notifications } from '@mantine/notifications';
import { IconCheck, IconX } from '@tabler/icons-react';
import { useCallback, useEffect, useRef, useState } from 'react';

import type {
  ChecklistItem,
  ChecklistResponse,
  Scan,
  ScanData,
  ScanResults,
  SseDoneEvent,
  SseErrorEvent,
  SsePageEvent,
  SseSkippedEvent,
  SseStartedEvent,
} from '../types';

import { apiFetch, describeApiError } from '../api';
import { type HeaderRow, headersForRequest } from '../utils/customHeaders';
import { plural } from '../utils/plural';
import { applyResults, EMPTY_SCAN, savedOptions } from '../utils/scanResults';
import { STATUS_COLORS } from '../utils/severity';

type SseEvent = SseDoneEvent | SseErrorEvent | SsePageEvent | SseSkippedEvent | SseStartedEvent;

export interface ScanOptions {
  /**
   * Added to every request to the site. Values are kept only in memory, to
   * refill the form after a failed scan; a saved scan has names alone.
   */
  headers: HeaderRow[];
  /** '' for no depth limit. */
  maxDepth: '' | number;
  maxPages: number;
  model: string;
  respectRobots: boolean;
  url: string;
}

/** The saved scan being shown, live or reopened. */
export interface ScanInfo {
  id: number;
  /** False for scans saved before results were kept: there's nothing to show. */
  resultsStored: boolean;
  /** null while a reopened scan is still loading. */
  status: null | Scan['status'];
  targetId: null | number;
}

/** How often a scan that's running elsewhere (another tab, before a refresh) is checked. */
export const FOLLOW_INTERVAL_MS = 3000;

/** Splits complete SSE events off *buffer*; returns them and the unfinished remainder. */
function takeEvents(buffer: string): [SseEvent[], string] {
  // Events are separated by a blank line; the last part may be incomplete.
  const parts = buffer.split('\n\n');
  const rest = parts.pop() ?? '';
  const events = parts.flatMap((part) =>
    part
      .split('\n')
      .filter((line) => line.startsWith('data: '))
      .map((line) => JSON.parse(line.slice(6)) as SseEvent),
  );
  return [events, rest];
}

/** Resolves after *ms*, or rejects as soon as *signal* aborts. */
function delay(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener(
      'abort',
      () => {
        clearTimeout(timer);
        reject(signal.reason as Error);
      },
      { once: true },
    );
  });
}

/** Cancels whatever *ref* was running and hands it a new controller. */
function takeOver(ref: { current: AbortController | null }) {
  ref.current?.abort();
  const controller = new AbortController();
  ref.current = controller;
  return controller;
}

async function fetchResults(id: number, after: number, signal: AbortSignal) {
  const response = await apiFetch(`/scans/${id}${after ? `?after=${after}` : ''}`, { signal });
  if (!response.ok) {
    const data = (await response.json().catch(() => ({}))) as { error?: unknown };
    throw new Error(describeApiError(data.error, `Couldn't load the scan (${response.status})`));
  }
  return (await response.json()) as ScanResults;
}

export function useScan() {
  const [scanData, setScanData] = useState<null | ScanData>(null);
  const [selectedPath, setSelectedPath] = useState<string>('');
  // A scan is in progress: streaming here, or followed while it runs elsewhere.
  const [loading, setLoading] = useState(false);
  // The scan in progress is running elsewhere, so it can't be stopped from here.
  const [following, setFollowing] = useState(false);
  const [scanInfo, setScanInfo] = useState<null | ScanInfo>(null);
  // What's been decided on the checklist about the findings, by fingerprint.
  const [verdicts, setVerdicts] = useState<ReadonlyMap<string, ChecklistItem>>(new Map());
  // The latest scan's options: the results screen shows its URL, and a scan
  // that fails before any results arrive refills the form with them.
  const [lastOptions, setLastOptions] = useState<null | ScanOptions>(null);
  // The running scan's (or the scan being loaded's) controller.
  const controllerRef = useRef<AbortController | null>(null);

  // Stop streaming if the app unmounts mid-scan.
  useEffect(() => () => controllerRef.current?.abort(), []);

  const loadVerdicts = useCallback(async (targetId: number, signal?: AbortSignal) => {
    try {
      const response = await apiFetch(`/targets/${targetId}/checklist`, { signal });
      if (!response.ok) return;
      const { items } = (await response.json()) as ChecklistResponse;
      if (!signal?.aborted) setVerdicts(new Map(items.map((item) => [item.fingerprint, item])));
    } catch {
      // Verdicts only add context to the results; carry on without them.
    }
  }, []);

  const startScan = async (options: ScanOptions) => {
    const { headers, maxDepth, maxPages, model, respectRobots, url } = options;
    const controller = takeOver(controllerRef);
    const { signal } = controller;

    // Once a scan is cancelled (New Scan, sign-out), its remaining events
    // must not repopulate the results.
    const update = (change: (prev: ScanData) => ScanData) => {
      if (!signal.aborted) setScanData((prev) => change(prev ?? EMPTY_SCAN));
    };
    const updateStatus = (status: Scan['status']) => {
      if (!signal.aborted) setScanInfo((prev) => prev && { ...prev, status });
    };

    // Empty results rather than none, so the results screen shows straight
    // away: the first page can take a minute to analyse.
    setLoading(true);
    setFollowing(false);
    setLastOptions(options);
    setScanData(EMPTY_SCAN);
    setScanInfo(null);
    setVerdicts(new Map());
    setSelectedPath('');
    let received = false;

    const notifId = notifications.show({
      autoClose: false,
      loading: true,
      message: 'Connecting…',
      title: 'Scanning…',
      withCloseButton: false,
    });

    try {
      const response = await apiFetch('/crawl', {
        body: JSON.stringify({
          headers: headersForRequest(headers),
          max_pages: maxPages,
          model,
          respect_robots: respectRobots,
          url,
          ...(maxDepth !== '' ? { max_depth: maxDepth } : {}),
        }),
        headers: { 'Content-Type': 'application/json' },
        method: 'POST',
        signal,
      });

      if (!response.ok) {
        const data = (await response.json().catch(() => ({}))) as { error?: unknown };
        throw new Error(describeApiError(data.error, `Scan failed (${response.status})`));
      }
      if (!response.body) throw new Error('No response body');

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let pageCount = 0;
      let skippedCount = 0;
      let finished = false;

      while (!finished) {
        const { done, value } = await reader.read();
        signal.throwIfAborted();
        if (done) break;

        let events: SseEvent[];
        [events, buffer] = takeEvents(buffer + decoder.decode(value, { stream: true }));

        for (const event of events) {
          if (event.type !== 'error') received = true;
          if (event.type === 'started') {
            setScanInfo({
              id: event.scan_id,
              resultsStored: true,
              status: 'running',
              targetId: event.target_id,
            });
            void loadVerdicts(event.target_id, signal);
          } else if (event.type === 'page') {
            const site = event.page;
            pageCount++;
            update((prev) => ({ ...prev, sites: [...prev.sites, site] }));
            if (pageCount === 1) setSelectedPath(site.path);
            notifications.update({
              autoClose: false,
              id: notifId,
              loading: true,
              message: `Scanned ${plural(pageCount, 'page')}…`,
              title: 'Scanning…',
              withCloseButton: false,
            });
          } else if (event.type === 'skipped') {
            skippedCount++;
            update((prev) => ({ ...prev, skipped: [...prev.skipped, event] }));
          } else if (event.type === 'done') {
            finished = true;
            updateStatus('complete');
            // Kept even when no page succeeded, so the skipped list can
            // explain why the scan came back empty.
            update((prev) => ({
              ...prev,
              certificate: event.certificate,
              pagesNotVisited: event.pages_not_visited,
              robots_txt: event.robots_txt,
            }));
            notifications.update({
              autoClose: 4000,
              color: STATUS_COLORS.ok,
              icon: <IconCheck size={16} />,
              id: notifId,
              loading: false,
              message:
                `Found ${plural(pageCount, 'page')}` +
                (skippedCount > 0 ? `, ${skippedCount} skipped.` : '.'),
              title: 'Scan complete',
              withCloseButton: true,
            });
          } else if (event.type === 'error') {
            throw new Error(event.message);
          }
        }
      }

      // The stream closed without a "done" (server restarted, network
      // dropped): don't present a partial scan as finished.
      if (!finished) {
        throw new Error('Lost the connection to the server before the scan finished.');
      }
    } catch (e) {
      if (signal.aborted) {
        notifications.hide(notifId);
        return;
      }
      updateStatus('failed');
      // Nothing to show (e.g. the server rejected the URL): back to the form,
      // which lastOptions refills. Partial results are kept.
      if (!received) setScanData(null);
      notifications.update({
        autoClose: 6000,
        color: 'red',
        icon: <IconX size={16} />,
        id: notifId,
        loading: false,
        message: e instanceof Error ? e.message : 'An unknown error occurred',
        title: 'Scan failed',
        withCloseButton: true,
      });
    } finally {
      // A cancelled scan has already handed over to reset() or a new scan.
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setLoading(false);
      }
    }
  };

  /**
   * Shows a saved scan. If it's still running (in another tab, or this one
   * before a refresh), new results are fetched as they arrive.
   */
  const openScan = useCallback(
    async (id: number) => {
      const controller = takeOver(controllerRef);
      const { signal } = controller;
      setLoading(false);
      setFollowing(false);
      setScanData(null);
      setVerdicts(new Map());
      setSelectedPath('');
      setScanInfo({ id, resultsStored: true, status: null, targetId: null });
      let shown = false;

      try {
        let results = await fetchResults(id, 0, signal);
        const { scan } = results;
        shown = true;
        setLastOptions(savedOptions(scan));
        setScanData(applyResults(EMPTY_SCAN, results));
        setSelectedPath(results.pages[0]?.path ?? '');
        setScanInfo({
          id,
          resultsStored: scan.results_stored,
          status: scan.status,
          targetId: scan.target_id,
        });
        void loadVerdicts(scan.target_id, signal);

        if (scan.status !== 'running') return;
        setLoading(true);
        setFollowing(true);
        while (results.scan.status === 'running') {
          await delay(FOLLOW_INTERVAL_MS, signal);
          const after = results.last_seq;
          results = await fetchResults(id, after, signal);
          const latest = results;
          setScanData((prev) => applyResults(prev ?? EMPTY_SCAN, latest));
          setSelectedPath((path) => path || (latest.pages[0]?.path ?? ''));
          setScanInfo((prev) => prev && { ...prev, status: latest.scan.status });
        }
      } catch (e) {
        if (signal.aborted) return;
        // A scan that was already showing keeps what it has (e.g. a network
        // blip while following it); otherwise there's nothing to show.
        if (!shown) setScanInfo(null);
        notifications.show({
          autoClose: 6000,
          color: 'red',
          icon: <IconX size={16} />,
          message: e instanceof Error ? e.message : 'An unknown error occurred',
          title: "Couldn't open the scan",
        });
      } finally {
        if (controllerRef.current === controller) {
          controllerRef.current = null;
          setLoading(false);
          setFollowing(false);
        }
      }
    },
    [loadVerdicts],
  );

  /** Re-reads the checklist, e.g. after statuses were changed there. */
  const refreshVerdicts = useCallback(() => {
    if (scanInfo?.targetId) void loadVerdicts(scanInfo.targetId);
  }, [loadVerdicts, scanInfo?.targetId]);

  /** Cancels any running scan and clears the results. */
  const reset = useCallback(() => {
    controllerRef.current?.abort();
    controllerRef.current = null;
    setLoading(false);
    setFollowing(false);
    setScanData(null);
    setScanInfo(null);
    setVerdicts(new Map());
    setSelectedPath('');
  }, []);

  return {
    following,
    lastOptions,
    loading,
    openScan,
    refreshVerdicts,
    reset,
    scanData,
    scanInfo,
    scanProgress: scanData?.sites.length ?? 0,
    selectedPath,
    setSelectedPath,
    startScan,
    verdicts,
  };
}
