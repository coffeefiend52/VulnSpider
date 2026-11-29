import {
  Badge,
  Button,
  Group,
  Paper,
  Select,
  Stack,
  Text,
  Textarea,
  Title,
  Tooltip,
} from '@mantine/core';
import { IconDownload } from '@tabler/icons-react';
import { useEffect, useState } from 'react';

import type { ChecklistItem, Scan, Target } from '../types';

import { API_URL, apiFetch } from '../api';
import { describeLocation } from '../utils/checklistLocation';
import { SeverityBadge } from './SeverityBadge';

type Status = ChecklistItem['status'];

const STATUS_OPTIONS: { label: string; value: Status }[] = [
  { label: 'Open', value: 'open' },
  { label: 'Confirmed', value: 'confirmed' },
  { label: 'False positive', value: 'false_positive' },
  { label: 'Fixed', value: 'fixed' },
];

// Not a status: filters on what the latest scan made of the item.
const MISSING_FILTER = 'latest:missing';

const FILTER_OPTIONS = [
  { label: 'All statuses', value: '' },
  ...STATUS_OPTIONS,
  { label: 'Not found in latest scan', value: MISSING_FILTER },
];

function LatestScanBadge({ item }: { item: ChecklistItem }) {
  if (item.in_latest_scan === 'missing') {
    return (
      <Tooltip label="The latest scan revisited where this was seen and didn't find it, so it may be fixed.">
        <Badge color="teal" size="xs" variant="light">
          Not found in latest scan
        </Badge>
      </Tooltip>
    );
  }
  if (item.in_latest_scan === 'not_checked') {
    return (
      <Tooltip label="The latest scan didn't revisit any page this was seen on, so it wasn't rechecked.">
        <Badge color="gray" size="xs" variant="light">
          Not rechecked
        </Badge>
      </Tooltip>
    );
  }
  return null;
}

function ItemLocation({ item }: { item: ChecklistItem }) {
  const text = (
    <Text c="dimmed" size="xs">
      {describeLocation(item)} · {item.kind}
    </Text>
  );
  if (item.pages.length < 2) return text;
  return (
    <Tooltip label={item.pages.join('\n')} multiline style={{ whiteSpace: 'pre-line' }} w={320}>
      {text}
    </Tooltip>
  );
}

async function getJson<T>(path: string): Promise<T> {
  const response = await apiFetch(path);
  if (!response.ok) throw new Error(`Request failed: ${response.status}`);
  return response.json() as Promise<T>;
}

export function ChecklistPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState<null | number>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [items, setItems] = useState<ChecklistItem[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [error, setError] = useState<null | string>(null);

  useEffect(() => {
    getJson<{ targets: Target[] }>('/targets')
      .then(({ targets }) => {
        setTargets(targets);
        if (targets.length > 0) setTargetId(targets[0].id);
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  useEffect(() => {
    if (targetId === null) return;
    Promise.all([
      getJson<{ scans: Scan[] }>(`/targets/${targetId}/scans`),
      getJson<{ items: ChecklistItem[] }>(`/targets/${targetId}/checklist`),
    ])
      .then(([scanResponse, checklistResponse]) => {
        setScans(scanResponse.scans);
        setItems(checklistResponse.items);
      })
      .catch((e: Error) => setError(e.message));
  }, [targetId]);

  const saveItem = async (
    fingerprint: string,
    body: Partial<Pick<ChecklistItem, 'notes' | 'status'>>,
  ) => {
    const response = await apiFetch(`/targets/${targetId}/checklist/${fingerprint}`, {
      body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json' },
      method: 'PATCH',
    });
    if (!response.ok) setError(`Could not save change (${response.status})`);
  };

  const updateLocal = (fingerprint: string, patch: Partial<ChecklistItem>) =>
    setItems((prev) =>
      prev.map((item) => (item.fingerprint === fingerprint ? { ...item, ...patch } : item)),
    );

  const handleStatusChange = (item: ChecklistItem, status: Status) => {
    updateLocal(item.fingerprint, { status });
    void saveItem(item.fingerprint, { status });
  };

  const handleNotesChange = (fingerprint: string, notes: string) =>
    updateLocal(fingerprint, { notes });

  const handleNotesBlur = (item: ChecklistItem) => {
    void saveItem(item.fingerprint, { notes: item.notes });
  };

  const visibleItems = !statusFilter
    ? items
    : statusFilter === MISSING_FILTER
      ? items.filter((i) => i.in_latest_scan === 'missing')
      : items.filter((i) => i.status === statusFilter);

  if (targets.length === 0 && !error) {
    return (
      <Text c="dimmed" mt="xl" ta="center">
        No targets yet. Run a scan and its checklist will appear here.
      </Text>
    );
  }

  return (
    <div className="checklist-page">
      <Stack gap="md">
        <Group align="flex-end" justify="space-between" wrap="wrap">
          <Select
            allowDeselect={false}
            data={targets.map((t) => ({
              label: `${t.base_url} (${t.scan_count} scan${t.scan_count === 1 ? '' : 's'})`,
              value: String(t.id),
            }))}
            label="Target"
            onChange={(v) => setTargetId(v ? Number(v) : null)}
            value={targetId === null ? null : String(targetId)}
            w={360}
          />
          {targetId !== null && (
            <Button
              component="a"
              href={`${API_URL}/targets/${targetId}/checklist.md`}
              leftSection={<IconDownload size={16} />}
              rel="noopener"
              target="_blank"
              variant="light"
            >
              Export markdown
            </Button>
          )}
        </Group>

        {error && (
          <Text c="red" size="sm">
            {error}
          </Text>
        )}

        {scans.length > 0 && (
          <Paper p="sm" radius="md" withBorder>
            <Text fw={600} mb="xs" size="sm">
              Scans
            </Text>
            <Stack gap={4}>
              {scans.map((scan) => (
                <Group gap="sm" key={scan.id}>
                  <Badge
                    color={
                      scan.status === 'complete'
                        ? 'teal'
                        : scan.status === 'failed'
                          ? 'red'
                          : 'blue'
                    }
                    size="sm"
                    variant="light"
                  >
                    {scan.status}
                  </Badge>
                  <Text size="sm">{new Date(scan.started_at).toLocaleString()}</Text>
                  {scan.page_count !== null && (
                    <Text size="xs">
                      {scan.page_count} page{scan.page_count !== 1 ? 's' : ''} scanned
                      {scan.skipped_count ? `, ${scan.skipped_count} skipped` : ''}
                    </Text>
                  )}
                  <Text c="dimmed" size="xs">
                    max {scan.options.max_pages as number} pages, depth{' '}
                    {(scan.options.max_depth as null | number) ?? 'unlimited'}
                  </Text>
                </Group>
              ))}
            </Stack>
          </Paper>
        )}

        <Group justify="space-between">
          <Title order={4}>Checklist</Title>
          <Select
            allowDeselect={false}
            data={FILTER_OPTIONS}
            onChange={(v) => setStatusFilter(v ?? '')}
            size="sm"
            value={statusFilter}
            w={200}
          />
        </Group>

        {visibleItems.length === 0 ? (
          <Text c="dimmed" mt="md" ta="center">
            {items.length === 0
              ? 'No checklist items for this target yet.'
              : 'Nothing matches this filter.'}
          </Text>
        ) : (
          <Stack gap="sm">
            {visibleItems.map((item) => (
              <Paper key={item.fingerprint} p="md" radius="md" withBorder>
                <Group align="flex-start" justify="space-between" wrap="nowrap">
                  <Stack gap={4} style={{ flex: 1, minWidth: 0 }}>
                    <Group gap="xs">
                      <SeverityBadge severity={item.severity} />
                      <Text fw={600} size="sm" style={{ wordBreak: 'break-word' }}>
                        {item.title}
                      </Text>
                      <LatestScanBadge item={item} />
                    </Group>
                    <ItemLocation item={item} />
                    <Textarea
                      autosize
                      minRows={1}
                      onBlur={() => handleNotesBlur(item)}
                      onChange={(e) => handleNotesChange(item.fingerprint, e.currentTarget.value)}
                      placeholder="Notes"
                      size="xs"
                      value={item.notes}
                    />
                  </Stack>
                  <Select
                    allowDeselect={false}
                    aria-label={`Status for ${item.title}`}
                    data={STATUS_OPTIONS}
                    onChange={(v) => v && handleStatusChange(item, v as Status)}
                    size="xs"
                    value={item.status}
                    w={160}
                  />
                </Group>
              </Paper>
            ))}
          </Stack>
        )}
      </Stack>
    </div>
  );
}
