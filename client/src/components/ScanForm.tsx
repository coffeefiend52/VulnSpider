import {
  Button,
  Checkbox,
  Group,
  NumberInput,
  Paper,
  Select,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { IconSearch } from '@tabler/icons-react';
import { useEffect, useState } from 'react';

import type { ScanOptions } from '../hooks/useScan';
import type { ModelsResponse } from '../types';

import { apiFetch, describeApiError } from '../api';

interface ScanFormProps {
  loading: boolean;
  onScan: (options: ScanOptions) => void;
}

const DEFAULT_MAX_PAGES = 50;

export function ScanForm({ loading, onScan }: ScanFormProps) {
  const [url, setUrl] = useState('');
  const [respectRobots, setRespectRobots] = useState(false);
  const [maxPages, setMaxPages] = useState<number>(DEFAULT_MAX_PAGES);
  const [maxDepth, setMaxDepth] = useState<'' | number>('');
  const [models, setModels] = useState<string[]>([]);
  const [selectedModel, setSelectedModel] = useState<string>('');
  const [modelsLoading, setModelsLoading] = useState(true);
  const [modelsError, setModelsError] = useState<null | string>(null);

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
        setSelectedModel(
          data.default && list.includes(data.default) ? data.default : (list[0] ?? ''),
        );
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
  }, []);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (url.trim()) {
      onScan({ maxDepth, maxPages, model: selectedModel, respectRobots, url: url.trim() });
    }
  };

  return (
    <div className="scan-form-wrapper">
      <Paper className="scan-form-card" p="xl" radius="md">
        <Stack gap="md">
          <div>
            <Title mb={4} order={3}>
              Scan a Website
            </Title>
            <Text c="dimmed" size="sm">
              Enter a URL to crawl and analyse for security vulnerabilities.
            </Text>
          </div>
          <form onSubmit={handleSubmit}>
            <Stack gap="sm">
              <Group align="flex-end" gap="sm">
                <TextInput
                  disabled={loading}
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
                  disabled={loading || !url.trim() || !selectedModel}
                  leftSection={<IconSearch size={16} />}
                  type="submit"
                >
                  {loading ? 'Scanning...' : 'Scan'}
                </Button>
              </Group>
              <Group align="flex-start" gap="sm" grow>
                <NumberInput
                  disabled={loading}
                  label="Max pages"
                  max={200}
                  min={1}
                  onChange={(v) => setMaxPages(typeof v === 'number' ? v : DEFAULT_MAX_PAGES)}
                  size="sm"
                  value={maxPages}
                />
                <Stack gap={4}>
                  <NumberInput
                    disabled={loading}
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
                disabled={loading || modelsLoading || models.length === 0}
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
                disabled={loading}
                label="Respect robots.txt"
                onChange={(e) => setRespectRobots(e.currentTarget.checked)}
                size="sm"
              />
            </Stack>
          </form>
        </Stack>
      </Paper>
    </div>
  );
}
