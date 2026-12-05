import { notifications } from '@mantine/notifications';
import { IconCheck, IconX } from '@tabler/icons-react';
import { useCallback, useEffect, useRef, useState } from 'react';

import type {
  ScanData,
  SseDoneEvent,
  SseErrorEvent,
  SsePageEvent,
  SseSkippedEvent,
} from '../types';

import { apiFetch, describeApiError } from '../api';
import { plural } from '../utils/plural';

type SseEvent = SseDoneEvent | SseErrorEvent | SsePageEvent | SseSkippedEvent;

export interface ScanOptions {
  /** '' for no depth limit. */
  maxDepth: '' | number;
  maxPages: number;
  model: string;
  respectRobots: boolean;
  url: string;
}

const EMPTY_SCAN: ScanData = {
  certificate: null,
  pagesNotVisited: null,
  robots_txt: null,
  sites: [],
  skipped: [],
};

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

export function useScan() {
  const [scanData, setScanData] = useState<null | ScanData>(null);
  const [selectedPath, setSelectedPath] = useState<string>('');
  const [loading, setLoading] = useState(false);
  // The latest scan's options: the results screen shows its URL, and a scan
  // that fails before any results arrive refills the form with them.
  const [lastOptions, setLastOptions] = useState<null | ScanOptions>(null);
  // The running scan's controller; aborting it stops the stream.
  const controllerRef = useRef<AbortController | null>(null);

  // Stop streaming if the app unmounts mid-scan.
  useEffect(() => () => controllerRef.current?.abort(), []);

  const startScan = async (options: ScanOptions) => {
    const { maxDepth, maxPages, model, respectRobots, url } = options;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    const { signal } = controller;

    // Once a scan is cancelled (New Scan, sign-out), its remaining events
    // must not repopulate the results.
    const update = (change: (prev: ScanData) => ScanData) => {
      if (!signal.aborted) setScanData((prev) => change(prev ?? EMPTY_SCAN));
    };

    // Empty results rather than none, so the results screen shows straight
    // away: the first page can take a minute to analyse.
    setLoading(true);
    setLastOptions(options);
    setScanData(EMPTY_SCAN);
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
          if (event.type === 'page') {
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
              color: 'teal',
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

  /** Cancels any running scan and clears the results. */
  const reset = useCallback(() => {
    controllerRef.current?.abort();
    controllerRef.current = null;
    setLoading(false);
    setScanData(null);
    setSelectedPath('');
  }, []);

  return {
    lastOptions,
    loading,
    reset,
    scanData,
    scanProgress: scanData?.sites.length ?? 0,
    selectedPath,
    setSelectedPath,
    startScan,
  };
}
