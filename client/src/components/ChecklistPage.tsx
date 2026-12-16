import {
  Badge,
  Button,
  Group,
  Loader,
  Paper,
  Select,
  Stack,
  Text,
  Textarea,
  Tooltip,
} from '@mantine/core';
import { IconDownload } from '@tabler/icons-react';
import { useEffect, useRef, useState } from 'react';

import type {
  ChecklistItem,
  ChecklistResponse,
  Scan,
  ScansResponse,
  Target,
  TargetsResponse,
} from '../types';

import { API_URL, apiFetch } from '../api';
import { describeLocation } from '../utils/checklistLocation';
import { plural } from '../utils/plural';
import { STATUS_COLORS } from '../utils/severity';
import { ErrorAlert } from './ErrorAlert';
import { PageTitle, SectionHeading } from './Headings';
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
        <Badge color={STATUS_COLORS.ok} size="xs" variant="light">
          Not found in latest scan
        </Badge>
      </Tooltip>
    );
  }
  if (item.in_latest_scan === 'not_checked') {
    return (
      <Tooltip label="The latest scan didn't revisit any page this was seen on, so it wasn't rechecked.">
        <Badge color={STATUS_COLORS.neutral} size="xs" variant="light">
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
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json() as Promise<T>;
}

function errorMessage(e: unknown) {
  return e instanceof Error ? e.message : 'Request failed';
}

type Editable = Pick<ChecklistItem, 'notes' | 'status'>;

type NoteState = 'saved' | 'saving';

/** How long "Saved" stays beside a note after it saves. */
const SAVED_SHOWN_MS = 2500;

const SCAN_STATUS_COLORS: Record<Scan['status'], string> = {
  complete: STATUS_COLORS.ok,
  failed: STATUS_COLORS.failed,
  interrupted: STATUS_COLORS.warning,
  running: STATUS_COLORS.neutral,
  stopped: STATUS_COLORS.warning,
};

interface ChecklistPageProps {
  /** Shows a saved scan's results. */
  onOpenScan?: (scanId: number) => void;
}

export function ChecklistPage({ onOpenScan }: ChecklistPageProps = {}) {
  const [targets, setTargets] = useState<null | Target[]>(null);
  const [targetId, setTargetId] = useState<null | number>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [items, setItems] = useState<ChecklistItem[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [error, setError] = useState<null | string>(null);
  // What the server holds for each item, to skip no-op saves and to roll
  // back a change the server rejected.
  const saved = useRef(new Map<string, Editable>());
  // Notes save when the field loses focus; this says so beside the field.
  const [noteStates, setNoteStates] = useState<Record<string, NoteState>>({});
  const noteTimers = useRef(new Map<string, ReturnType<typeof setTimeout>>());

  useEffect(() => {
    const timers = noteTimers.current;
    return () => timers.forEach(clearTimeout);
  }, []);

  useEffect(() => {
    let ignore = false;
    getJson<TargetsResponse>('/targets')
      .then(({ targets }) => {
        if (ignore) return;
        setTargets(targets);
        if (targets.length > 0) setTargetId(targets[0].id);
      })
      .catch((e: unknown) => {
        if (ignore) return;
        setTargets([]);
        setError(errorMessage(e));
      });
    return () => {
      ignore = true;
    };
  }, []);

  useEffect(() => {
    if (targetId === null) return;
    // Switching targets quickly must not show the previous target's results.
    let ignore = false;
    setScans([]);
    setItems([]);
    Promise.all([
      getJson<ScansResponse>(`/targets/${targetId}/scans`),
      getJson<ChecklistResponse>(`/targets/${targetId}/checklist`),
    ])
      .then(([scanResponse, checklistResponse]) => {
        if (ignore) return;
        saved.current = new Map(
          checklistResponse.items.map((i) => [i.fingerprint, { notes: i.notes, status: i.status }]),
        );
        setScans(scanResponse.scans);
        setItems(checklistResponse.items);
        setError(null);
      })
      .catch((e: unknown) => {
        if (!ignore) setError(errorMessage(e));
      });
    return () => {
      ignore = true;
    };
  }, [targetId]);

  const updateLocal = (fingerprint: string, patch: Partial<ChecklistItem>) =>
    setItems((prev) =>
      prev.map((item) => (item.fingerprint === fingerprint ? { ...item, ...patch } : item)),
    );

  /** Saves *change*; true once the server has it. */
  const saveItem = async (fingerprint: string, change: Partial<Editable>): Promise<boolean> => {
    const before = saved.current.get(fingerprint);
    if (!before) return false;
    try {
      const response = await apiFetch(`/targets/${targetId}/checklist/${fingerprint}`, {
        body: JSON.stringify(change),
        headers: { 'Content-Type': 'application/json' },
        method: 'PATCH',
      });
      if (!response.ok) throw new Error(`Couldn't save the change (${response.status})`);
      saved.current.set(fingerprint, { ...before, ...change });
      setError(null);
      return true;
    } catch (e) {
      // Show what the server actually holds rather than an unsaved edit.
      const reverted = Object.fromEntries(
        Object.keys(change).map((key) => [key, before[key as keyof Editable]]),
      );
      updateLocal(fingerprint, reverted);
      setError(
        e instanceof TypeError
          ? "Couldn't reach the server; the change wasn't saved."
          : errorMessage(e),
      );
      return false;
    }
  };

  const handleStatusChange = (item: ChecklistItem, status: Status) => {
    updateLocal(item.fingerprint, { status });
    void saveItem(item.fingerprint, { status });
  };

  const handleNotesChange = (fingerprint: string, notes: string) =>
    updateLocal(fingerprint, { notes });

  const setNoteState = (fingerprint: string, state: NoteState | undefined) =>
    setNoteStates((prev) => {
      const next = { ...prev };
      if (state) next[fingerprint] = state;
      else delete next[fingerprint];
      return next;
    });

  const handleNotesBlur = async (item: ChecklistItem) => {
    if (saved.current.get(item.fingerprint)?.notes === item.notes) return;
    const { fingerprint } = item;
    clearTimeout(noteTimers.current.get(fingerprint));
    setNoteState(fingerprint, 'saving');
    // A failed save shows the error alert instead.
    if (!(await saveItem(fingerprint, { notes: item.notes }))) {
      setNoteState(fingerprint, undefined);
      return;
    }
    setNoteState(fingerprint, 'saved');
    noteTimers.current.set(
      fingerprint,
      setTimeout(() => setNoteState(fingerprint, undefined), SAVED_SHOWN_MS),
    );
  };

  const visibleItems = !statusFilter
    ? items
    : statusFilter === MISSING_FILTER
      ? items.filter((i) => i.in_latest_scan === 'missing')
      : items.filter((i) => i.status === statusFilter);

  if (targets === null) {
    return (
      <Group justify="center" mt="xl">
        <Loader size="sm" />
      </Group>
    );
  }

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
              label: `${t.base_url} (${plural(t.scan_count, 'scan')})`,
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

        {error && <ErrorAlert onClose={() => setError(null)}>{error}</ErrorAlert>}

        {scans.length > 0 && (
          <Paper p="sm" radius="md" withBorder>
            <SectionHeading>Scans</SectionHeading>
            <Stack gap={4}>
              {scans.map((scan) => (
                <Group gap="sm" key={scan.id}>
                  <Badge color={SCAN_STATUS_COLORS[scan.status]} size="sm" variant="light">
                    {scan.status}
                  </Badge>
                  <Text size="sm">{new Date(scan.started_at).toLocaleString()}</Text>
                  {scan.page_count !== null && (
                    <Text size="xs">
                      {plural(scan.page_count, 'page')} scanned
                      {scan.skipped_count ? `, ${scan.skipped_count} skipped` : ''}
                    </Text>
                  )}
                  <Text c="dimmed" size="xs">
                    max {scan.options.max_pages as number} pages, depth{' '}
                    {(scan.options.max_depth as null | number) ?? 'unlimited'}
                  </Text>
                  {onOpenScan && (
                    <Button
                      aria-label={`Open scan from ${new Date(scan.started_at).toLocaleString()}`}
                      onClick={() => onOpenScan(scan.id)}
                      size="compact-xs"
                      variant="subtle"
                    >
                      {scan.status === 'running' ? 'Follow' : 'Open'}
                    </Button>
                  )}
                </Group>
              ))}
            </Stack>
          </Paper>
        )}

        <Group justify="space-between">
          <PageTitle>Checklist</PageTitle>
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
                      aria-label={`Notes for ${item.title}`}
                      autosize
                      minRows={1}
                      onBlur={() => void handleNotesBlur(item)}
                      onChange={(e) => handleNotesChange(item.fingerprint, e.currentTarget.value)}
                      placeholder="Notes (saved when you leave the field)"
                      rightSection={
                        <Text aria-live="polite" c="dimmed" size="xs">
                          {noteStates[item.fingerprint] === 'saving'
                            ? 'Saving…'
                            : noteStates[item.fingerprint] === 'saved'
                              ? 'Saved'
                              : ''}
                        </Text>
                      }
                      rightSectionWidth={64}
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
