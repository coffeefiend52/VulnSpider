import {
  ActionIcon,
  Autocomplete,
  Button,
  Group,
  PasswordInput,
  Stack,
  Text,
  Tooltip,
} from '@mantine/core';
import { IconPlus, IconTrash } from '@tabler/icons-react';

import {
  COMMON_HEADER_NAMES,
  type HeaderRow,
  type HeaderRowErrors,
  MAX_CUSTOM_HEADERS,
  newHeaderRow,
} from '../utils/customHeaders';

interface CustomHeadersInputProps {
  errors: Map<number, HeaderRowErrors>;
  onChange: (rows: HeaderRow[]) => void;
  rows: HeaderRow[];
  /** The site's host, to say where the headers go. */
  targetHost: null | string;
}

/** Headers to add to every request of a scan, e.g. to scan a site signed in. */
export function CustomHeadersInput({
  errors,
  onChange,
  rows,
  targetHost,
}: CustomHeadersInputProps) {
  const update = (id: number, change: Partial<HeaderRow>) =>
    onChange(rows.map((row) => (row.id === id ? { ...row, ...change } : row)));

  return (
    <Stack gap="xs">
      <Group align="flex-end" justify="space-between" wrap="nowrap">
        {/* Takes the room the button leaves and wraps, so the button keeps its full width. */}
        <div style={{ flex: 1, minWidth: 0 }}>
          <Text fw={500} size="sm">
            Custom headers
          </Text>
          <Text c="dimmed" size="xs" style={{ overflowWrap: 'anywhere' }}>
            Added to every request to {targetHost ?? 'the site'}, never to other sites. Values
            aren&apos;t saved with the scan.
          </Text>
        </div>
        <Button
          disabled={rows.length >= MAX_CUSTOM_HEADERS}
          leftSection={<IconPlus size={14} />}
          onClick={() => onChange([...rows, newHeaderRow()])}
          size="xs"
          style={{ flexShrink: 0 }}
          variant="subtle"
        >
          Add header
        </Button>
      </Group>
      {rows.map((row, index) => (
        <Group align="flex-start" gap="xs" key={row.id} wrap="nowrap">
          <Autocomplete
            aria-label={`Header ${index + 1} name`}
            data={COMMON_HEADER_NAMES}
            error={errors.get(row.id)?.name}
            onChange={(name) => update(row.id, { name })}
            placeholder="Header name"
            size="sm"
            style={{ flex: 2 }}
            value={row.name}
          />
          {/* Masked, as values are often tokens or session cookies. */}
          <PasswordInput
            aria-label={`Header ${index + 1} value`}
            autoComplete="off"
            error={errors.get(row.id)?.value}
            onChange={(e) => update(row.id, { value: e.currentTarget.value })}
            placeholder="Value"
            size="sm"
            style={{ flex: 3 }}
            value={row.value}
          />
          <Tooltip label="Remove header">
            <ActionIcon
              aria-label={`Remove header ${index + 1}`}
              color="gray"
              mt="xxs"
              onClick={() => onChange(rows.filter((r) => r.id !== row.id))}
              variant="subtle"
            >
              <IconTrash size={16} />
            </ActionIcon>
          </Tooltip>
        </Group>
      ))}
    </Stack>
  );
}
