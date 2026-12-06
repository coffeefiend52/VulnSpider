import type { ScanOptions } from '../hooks/useScan';
import type { ScanData, ScanResults, ScanSummary } from '../types';

export const EMPTY_SCAN: ScanData = {
  certificate: null,
  pagesNotVisited: null,
  robots_txt: null,
  sites: [],
  skipped: [],
};

/** *prev* with a saved scan's results (or the part after an earlier fetch) added. */
export function applyResults(prev: ScanData, results: ScanResults): ScanData {
  const { done } = results;
  return {
    ...prev,
    sites: [...prev.sites, ...results.pages],
    skipped: [...prev.skipped, ...results.skipped],
    ...(done
      ? {
          certificate: done.certificate,
          pagesNotVisited: done.pages_not_visited,
          robots_txt: done.robots_txt,
        }
      : {}),
  };
}

/** The options a saved scan ran with, as the scan form takes them. */
export function savedOptions(scan: ScanSummary): ScanOptions {
  const { options } = scan;
  return {
    maxDepth: typeof options.max_depth === 'number' ? options.max_depth : '',
    maxPages: typeof options.max_pages === 'number' ? options.max_pages : 50,
    model: typeof options.model === 'string' ? options.model : '',
    respectRobots: options.respect_robots === true,
    // Scans saved before the start URL was recorded only have the site.
    url: typeof options.url === 'string' ? options.url : scan.base_url,
  };
}

const SCAN_PATH = /^\/scans\/(\d+)\/?$/;

/** The id in a /scans/<id> path, or null for any other path. */
export function scanIdFromPath(pathname: string): null | number {
  const match = SCAN_PATH.exec(pathname);
  return match ? Number(match[1]) : null;
}
