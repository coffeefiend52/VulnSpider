import { notifications } from '@mantine/notifications';
import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { FOLLOW_INTERVAL_MS, useScan } from './useScan';

// Builds a fake fetch Response whose body streams the given raw SSE text
// back in one chunk, mirroring what the server sends from /crawl.
function sseResponse(sseText: string) {
  const encoder = new TextEncoder();
  let delivered = false;
  const reader = {
    read: async () => {
      if (!delivered) {
        delivered = true;
        return { done: false, value: encoder.encode(sseText) };
      }
      return { done: true, value: undefined };
    },
  };
  return {
    body: { getReader: () => reader },
    json: async () => ({}),
    ok: true,
  } as unknown as Response;
}

const OPTIONS = {
  headers: [],
  maxDepth: '' as const,
  maxPages: 10,
  model: 'qwen2.5-coder:7b',
  respectRobots: false,
  url: 'https://example.com',
};

const DONE = `data: ${JSON.stringify({ certificate: null, pages_not_visited: 0, robots_txt: null, type: 'done' })}\n\n`;

const samplePage = {
  code_analysis: [],
  code_analysis_errors: [],
  cookie_analysis: [],
  header_analysis: [],
  html_content: '',
  links: [],
  path: '/',
  prefilter_candidates: [],
  response_headers: [],
  truncated_sources: [],
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('useScan', () => {
  it('calls the /crawl endpoint the server actually serves', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        sseResponse(
          `data: ${JSON.stringify({ page: samplePage, type: 'page' })}\n\n` +
            `data: ${JSON.stringify({ certificate: null, pages_not_visited: 0, robots_txt: null, type: 'done' })}\n\n`,
        ),
      );
    vi.stubGlobal('fetch', fetchMock);

    const { result } = renderHook(() => useScan());

    await act(async () => {
      await result.current.startScan(OPTIONS);
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [calledUrl] = fetchMock.mock.calls[0];
    expect(calledUrl).toMatch(/\/crawl$/);
    expect(calledUrl).not.toMatch(/\/crawl\/stream$/);
  });

  it('sends the custom headers, leaving out empty rows', async () => {
    const fetchMock = vi.fn().mockResolvedValue(sseResponse(DONE));
    vi.stubGlobal('fetch', fetchMock);
    const { result } = renderHook(() => useScan());

    await act(async () => {
      await result.current.startScan({
        ...OPTIONS,
        headers: [
          { id: 1, name: ' Authorization ', value: 'Bearer t ' },
          { id: 2, name: '', value: '' },
        ],
      });
    });

    const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string) as {
      headers: Record<string, string>;
    };
    expect(body.headers).toEqual({ Authorization: 'Bearer t' });
  });

  it('streams page events into scanData as they arrive', async () => {
    const certificate = { expired: false, issues: [], notAfter: 'Jan 1 00:00:00 2030 GMT' };
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        sseResponse(
          `data: ${JSON.stringify({ page: samplePage, type: 'page' })}\n\n` +
            `data: ${JSON.stringify({ certificate, pages_not_visited: 0, robots_txt: null, type: 'done' })}\n\n`,
        ),
      );
    vi.stubGlobal('fetch', fetchMock);

    const { result } = renderHook(() => useScan());

    await act(async () => {
      await result.current.startScan(OPTIONS);
    });

    await waitFor(() => {
      expect(result.current.scanData?.sites).toHaveLength(1);
    });
    expect(result.current.scanData?.sites[0].path).toBe('/');
    expect(result.current.scanData?.certificate).toEqual(certificate);
    expect(result.current.loading).toBe(false);
  });

  it('has empty results while waiting for the first event', async () => {
    let respond: (response: Response) => void = () => {};
    vi.stubGlobal(
      'fetch',
      vi.fn(() => new Promise<Response>((resolve) => (respond = resolve))),
    );

    const { result } = renderHook(() => useScan());
    let scan: Promise<void> = Promise.resolve();
    act(() => {
      scan = result.current.startScan(OPTIONS);
    });

    // Not null, so the app leaves the form straight away.
    expect(result.current.scanData).toEqual({
      certificate: null,
      pagesNotVisited: null,
      robots_txt: null,
      sites: [],
      skipped: [],
    });
    expect(result.current.loading).toBe(true);
    expect(result.current.lastOptions).toEqual(OPTIONS);

    await act(async () => {
      respond(sseResponse(DONE));
      await scan;
    });
    expect(result.current.loading).toBe(false);
  });

  it('goes back to no results when the scan fails before anything arrives', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        json: async () => ({ error: 'Invalid URL' }),
        ok: false,
        status: 400,
      } as unknown as Response),
    );

    const { result } = renderHook(() => useScan());
    await act(async () => {
      await result.current.startScan(OPTIONS);
    });

    expect(result.current.scanData).toBeNull();
    expect(result.current.loading).toBe(false);
    // Kept, so the form can be refilled.
    expect(result.current.lastOptions).toEqual(OPTIONS);
  });

  it('collects skipped pages and keeps them even when no page succeeded', async () => {
    const skipped = {
      message: 'connection refused',
      path: '/down',
      reason: 'fetch_failed',
      type: 'skipped',
      url: 'https://example.com/down',
    };
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        sseResponse(
          `data: ${JSON.stringify(skipped)}

` +
            `data: ${JSON.stringify({ certificate: null, pages_not_visited: 3, robots_txt: null, type: 'done' })}

`,
        ),
      ),
    );

    const { result } = renderHook(() => useScan());

    await act(async () => {
      await result.current.startScan(OPTIONS);
    });

    await waitFor(() => {
      expect(result.current.scanData?.skipped).toEqual([skipped]);
    });
    expect(result.current.scanData?.sites).toEqual([]);
    expect(result.current.scanData?.pagesNotVisited).toBe(3);
  });

  it('does not treat a stream that closes before "done" as a finished scan', async () => {
    const show = vi.spyOn(notifications, 'update');
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValue(
          sseResponse(`data: ${JSON.stringify({ page: samplePage, type: 'page' })}\n\n`),
        ),
    );

    const { result } = renderHook(() => useScan());
    await act(async () => {
      await result.current.startScan(OPTIONS);
    });

    expect(result.current.loading).toBe(false);
    expect(show).toHaveBeenLastCalledWith(
      expect.objectContaining({ color: 'red', title: 'Scan failed' }),
    );
    // The pages that did arrive are kept.
    expect(result.current.scanData?.sites).toHaveLength(1);
    show.mockRestore();
  });

  it('records the saved scan the stream says it started', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) =>
        url.endsWith('/crawl')
          ? sseResponse(
              `data: ${JSON.stringify({ scan_id: 7, target_id: 3, type: 'started' })}\n\n` + DONE,
            )
          : ({ json: async () => ({ items: [] }), ok: true } as unknown as Response),
      ),
    );

    const { result } = renderHook(() => useScan());
    await act(async () => {
      await result.current.startScan(OPTIONS);
    });

    expect(result.current.scanInfo).toEqual({
      id: 7,
      resultsStored: true,
      status: 'complete',
      targetId: 3,
    });
  });

  it('follows a reopened scan that is still running until it finishes', async () => {
    vi.useFakeTimers();
    const scan = {
      base_url: 'https://example.com',
      finished_at: null,
      id: 5,
      options: { url: 'https://example.com/start' },
      page_count: 1,
      results_stored: true,
      skipped_count: 0,
      started_at: '2026-12-05T10:00:00+00:00',
      status: 'running',
      target_id: 3,
    };
    const fetchMock = vi.fn(async (url: string) => {
      const body = url.endsWith('/scans/5')
        ? { done: null, last_seq: 1, pages: [samplePage], scan, skipped: [] }
        : url.endsWith('/scans/5?after=1')
          ? {
              done: { certificate: null, pages_not_visited: 0, robots_txt: null, type: 'done' },
              last_seq: 3,
              pages: [{ ...samplePage, path: '/two' }],
              scan: { ...scan, status: 'complete' },
              skipped: [],
            }
          : { items: [] };
      return { json: async () => body, ok: true } as unknown as Response;
    });
    vi.stubGlobal('fetch', fetchMock);

    const { result } = renderHook(() => useScan());
    let opening: Promise<void> = Promise.resolve();
    await act(async () => {
      opening = result.current.openScan(5);
      await vi.advanceTimersByTimeAsync(0);
    });

    expect(result.current.scanData?.sites.map((s) => s.path)).toEqual(['/']);
    expect(result.current.lastOptions?.url).toBe('https://example.com/start');
    expect(result.current.loading).toBe(true);
    expect(result.current.following).toBe(true);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(FOLLOW_INTERVAL_MS);
      await opening;
    });
    vi.useRealTimers();

    expect(result.current.scanData?.sites.map((s) => s.path)).toEqual(['/', '/two']);
    expect(result.current.scanInfo?.status).toBe('complete');
    expect(result.current.loading).toBe(false);
    expect(result.current.following).toBe(false);
  });

  it('shows nothing when a scan cannot be opened', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        json: async () => ({ error: 'scan not found' }),
        ok: false,
        status: 404,
      } as unknown as Response),
    );

    const { result } = renderHook(() => useScan());
    await act(async () => {
      await result.current.openScan(99);
    });

    expect(result.current.scanData).toBeNull();
    expect(result.current.scanInfo).toBeNull();
  });

  it('stops a running scan on reset, so later events are dropped', async () => {
    const encoder = new TextEncoder();
    let releaseSecondChunk = () => {};
    const chunks = [
      Promise.resolve(`data: ${JSON.stringify({ page: samplePage, type: 'page' })}\n\n`),
      new Promise<string>((resolve) => {
        releaseSecondChunk = () =>
          resolve(
            `data: ${JSON.stringify({ page: { ...samplePage, path: '/late' }, type: 'page' })}\n\n` +
              DONE,
          );
      }),
    ];
    let signal: AbortSignal | undefined;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: string, init?: RequestInit) => {
        signal = init?.signal ?? undefined;
        return {
          body: {
            getReader: () => ({
              read: async () => {
                const chunk = chunks.shift();
                return chunk
                  ? { done: false, value: encoder.encode(await chunk) }
                  : { done: true, value: undefined };
              },
            }),
          },
          ok: true,
        } as unknown as Response;
      }),
    );

    const { result } = renderHook(() => useScan());
    let scan: Promise<void> = Promise.resolve();
    act(() => {
      scan = result.current.startScan(OPTIONS);
    });
    await waitFor(() => expect(result.current.scanData?.sites).toHaveLength(1));

    act(() => result.current.reset());
    expect(signal?.aborted).toBe(true);
    await act(async () => {
      releaseSecondChunk();
      await scan;
    });

    expect(result.current.scanData).toBeNull();
    expect(result.current.loading).toBe(false);
  });
});
