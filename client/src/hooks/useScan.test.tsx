import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { useScan } from './useScan';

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
      await result.current.startScan('https://example.com', false, 10, '', 'qwen2.5-coder:7b');
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [calledUrl] = fetchMock.mock.calls[0];
    expect(calledUrl).toMatch(/\/crawl$/);
    expect(calledUrl).not.toMatch(/\/crawl\/stream$/);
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
      await result.current.startScan('https://example.com', false, 10, '', 'qwen2.5-coder:7b');
    });

    await waitFor(() => {
      expect(result.current.scanData?.sites).toHaveLength(1);
    });
    expect(result.current.scanData?.sites[0].path).toBe('/');
    expect(result.current.scanData?.certificate).toEqual(certificate);
    expect(result.current.loading).toBe(false);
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
      await result.current.startScan('https://example.com', false, 10, '', 'qwen2.5-coder:7b');
    });

    await waitFor(() => {
      expect(result.current.scanData?.skipped).toEqual([skipped]);
    });
    expect(result.current.scanData?.sites).toEqual([]);
    expect(result.current.scanData?.pagesNotVisited).toBe(3);
  });
});
