import {
  Button,
  Checkbox,
  Divider,
  Group,
  NumberInput,
  Paper,
  Select,
  Stack,
  Text,
  TextInput,
} from '@mantine/core';
import { IconSearch } from '@tabler/icons-react';
import { useEffect, useState } from 'react';

import type { ScanOptions } from '../hooks/useScan';
import type { ModelsResponse } from '../types';

import { apiFetch, describeApiError } from '../api';
import { type HeaderRow, validateHeaderRows } from '../utils/customHeaders';
import { CustomHeadersInput } from './CustomHeadersInput';
import { PageTitle } from './Headings';

interface ScanFormProps {
  /** Values to start with, e.g. those of a scan that just failed. */
  initialOptions?: null | ScanOptions;
  onScan: (options: ScanOptions) => void;
}

const DEFAULT_MAX_PAGES = 50;

export function ScanForm({ initialOptions, onScan }: ScanFormProps) {
  const [url, setUrl] = useState(initialOptions?.url ?? '');
  const [respectRobots, setRespectRobots] = useState(initialOptions?.respectRobots ?? false);
  const [maxPages, setMaxPages] = useState<number>(initialOptions?.maxPages ?? DEFAULT_MAX_PAGES);
  const [maxDepth, setMaxDepth] = useState<'' | number>(initialOptions?.maxDepth ?? '');
  const [models, setModels] = useState<string[]>([]);
  const [selectedModel, setSelectedModel] = useState<string>('');
  const [modelsLoading, setModelsLoading] = useState(true);
  const [modelsError, setModelsError] = useState<null | string>(null);
  const [headerRows, setHeaderRows] = useState<HeaderRow[]>(initialOptions?.headers ?? []);
  // Header mistakes show once a scan is tried, not while rows are half-typed.
  const [showHeaderErrors, setShowHeaderErrors] = useState(false);
  const headerErrors = validateHeaderRows(headerRows);

  let targetHost: null | string = null;
  try {
    targetHost = new URL(url.trim()).host || null;
  } catch {
    // Not a full URL yet.
  }

  useEffect(() => {
    let ignore = false;
    apiFetch('/models')
      .then(async (response) => {
        const data = (await response.json().catch(() => ({}))) as {
          error?: unknown;
        } & Partial<ModelsResponse>;
        if (!response.ok) {
          throw new Error(
            describeApiError(data.error, `Couldn't load models (${response.status})`),
          );
        }
        return data;
      })
      .then((data) => {
        if (ignore) return;
        const list = data.models ?? [];
        setModels(list);
        const preferred = [initialOptions?.model, data.default].find((m) => m && list.includes(m));
        setSelectedModel(preferred ?? list[0] ?? '');
      })
      .catch((e: unknown) => {
        if (!ignore) setModelsError(e instanceof Error ? e.message : "Couldn't load models");
      })
      .finally(() => {
        if (!ignore) setModelsLoading(false);
      });
    return () => {
      ignore = true;
    };
    // Only the first render's initialOptions apply, like the other fields.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (headerErrors.size > 0) {
      setShowHeaderErrors(true);
      return;
    }
    if (url.trim()) {
      onScan({
        headers: headerRows,
        maxDepth,
        maxPages,
        model: selectedModel,
        respectRobots,
        url: url.trim(),
      });
    }
  };

  return (
    <div className="form-page">
      <Paper className="form-card" p="xl" radius="md">
        <Stack gap="md">
          <div>
            <PageTitle mb="xxs">Scan a website</PageTitle>
            <Text c="dimmed" size="sm">
              Enter a URL to crawl and analyse for security vulnerabilities.
            </Text>
          </div>
          <form onSubmit={handleSubmit}>
            <Stack gap="sm">
              <Group align="flex-end" gap="sm">
                <TextInput
                  flex={1}
                  leftSection={<IconSearch size={16} />}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://example.com"
                  required
                  type="url"
                  value={url}
                />
                <Button
                  // The server rejects a scan without an installed model.
                  disabled={!url.trim() || !selectedModel}
                  leftSection={<IconSearch size={16} />}
                  type="submit"
                >
                  Scan
                </Button>
              </Group>
              <Group align="flex-start" gap="sm" grow>
                <NumberInput
                  label="Max pages"
                  max={200}
                  min={1}
                  onChange={(v) => setMaxPages(typeof v === 'number' ? v : DEFAULT_MAX_PAGES)}
                  size="sm"
                  value={maxPages}
                />
                <Stack gap="xxs">
                  <NumberInput
                    label="Max depth"
                    max={20}
                    min={1}
                    onChange={(v) => setMaxDepth(typeof v === 'number' ? v : '')}
                    placeholder="Unlimited"
                    size="sm"
                    value={maxDepth}
                  />
                  <Text c="dimmed" size="xs">
                    Leave empty for unlimited
                  </Text>
                </Stack>
              </Group>
              <Select
                data={models}
                disabled={modelsLoading || models.length === 0}
                error={modelsError}
                label="Model"
                onChange={(v) => setSelectedModel(v ?? '')}
                placeholder={
                  modelsLoading
                    ? 'Loading models…'
                    : models.length === 0
                      ? 'No models available'
                      : 'Select a model'
                }
                size="sm"
                value={selectedModel}
              />
              <Checkbox
                checked={respectRobots}
                label="Respect robots.txt"
                onChange={(e) => setRespectRobots(e.currentTarget.checked)}
                size="sm"
              />
              <Divider />
              <CustomHeadersInput
                errors={showHeaderErrors ? headerErrors : new Map()}
                onChange={setHeaderRows}
                rows={headerRows}
                targetHost={targetHost}
              />
            </Stack>
          </form>
        </Stack>
      </Paper>
    </div>
  );
}
