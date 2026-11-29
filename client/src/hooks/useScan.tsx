import { notifications } from '@mantine/notifications';
import { IconCheck, IconX } from '@tabler/icons-react';
import { useState } from 'react';

import type {
  ScanData,
  Site,
  SseDoneEvent,
  SseErrorEvent,
  SsePageEvent,
  SseSkippedEvent,
} from '../types';

import { apiFetch, describeApiError } from '../api';

type SseEvent = SseDoneEvent | SseErrorEvent | SsePageEvent | SseSkippedEvent;

const EMPTY_SCAN: ScanData = {
  certificate: null,
  pagesNotVisited: null,
  robots_txt: null,
  sites: [],
  skipped: [],
};

function plural(count: number, word: string) {
  return `${count} ${word}${count !== 1 ? 's' : ''}`;
}

export function useScan() {
  const [scanData, setScanData] = useState<null | ScanData>(null);
  const [selectedPath, setSelectedPath] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [scanProgress, setScanProgress] = useState<number>(0);

  const startScan = async (
    url: string,
    respectRobots: boolean,
    maxPages: number,
    maxDepth: '' | number,
    model: string,
  ) => {
    setLoading(true);
    setScanProgress(0);
    setScanData(null);
    setSelectedPath('');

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
      let firstPage = true;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });

        // SSE events are delimited by double newlines
        const parts = buffer.split('\n\n');
        buffer = parts.pop() ?? '';

        for (const part of parts) {
          for (const line of part.split('\n')) {
            if (!line.startsWith('data: ')) continue;
            const event = JSON.parse(line.slice(6)) as SseEvent;

            if (event.type === 'page') {
              const site: Site = {
                ...event.page,
                code_analysis: Array.isArray(event.page.code_analysis)
                  ? event.page.code_analysis
                  : [],
                code_analysis_errors: Array.isArray(event.page.code_analysis_errors)
                  ? event.page.code_analysis_errors
                  : [],
                cookie_analysis: Array.isArray(event.page.cookie_analysis)
                  ? event.page.cookie_analysis
                  : [],
                header_analysis: Array.isArray(event.page.header_analysis)
                  ? event.page.header_analysis
                  : [],
                prefilter_candidates: Array.isArray(event.page.prefilter_candidates)
                  ? event.page.prefilter_candidates
                  : [],
                truncated_sources: Array.isArray(event.page.truncated_sources)
                  ? event.page.truncated_sources
                  : [],
              };
              pageCount++;
              setScanProgress(pageCount);
              setScanData((prev) => {
                const base = prev ?? EMPTY_SCAN;
                return { ...base, sites: [...base.sites, site] };
              });
              if (firstPage) {
                firstPage = false;
                setSelectedPath(site.path);
              }
              notifications.update({
                autoClose: false,
                id: notifId,
                loading: true,
                message: `Scanned ${pageCount} page${pageCount !== 1 ? 's' : ''}…`,
                title: 'Scanning…',
                withCloseButton: false,
              });
            } else if (event.type === 'skipped') {
              skippedCount++;
              setScanData((prev) => {
                const base = prev ?? EMPTY_SCAN;
                return { ...base, skipped: [...base.skipped, event] };
              });
            } else if (event.type === 'done') {
              // Kept even when no page succeeded, so the skipped list can
              // explain why the scan came back empty.
              setScanData((prev) => ({
                ...(prev ?? EMPTY_SCAN),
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
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'An unknown error occurred';
      notifications.update({
        autoClose: 6000,
        color: 'red',
        icon: <IconX size={16} />,
        id: notifId,
        loading: false,
        message: msg,
        title: 'Scan failed',
        withCloseButton: true,
      });
    } finally {
      setLoading(false);
    }
  };

  const reset = () => setScanData(null);

  return {
    loading,
    reset,
    scanData,
    scanProgress,
    selectedPath,
    setSelectedPath,
    startScan,
  };
}
