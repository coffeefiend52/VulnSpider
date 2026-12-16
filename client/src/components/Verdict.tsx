import { Badge, Tooltip } from '@mantine/core';

import type { ChecklistItem } from '../types';

import { STATUS_COLORS } from '../utils/severity';
import { useVerdict } from '../utils/verdicts';

const LABELS: Record<Exclude<ChecklistItem['status'], 'open'>, { color: string; label: string }> = {
  confirmed: { color: STATUS_COLORS.failed, label: 'Confirmed' },
  false_positive: { color: STATUS_COLORS.neutral, label: 'Marked false positive' },
  fixed: { color: STATUS_COLORS.ok, label: 'Marked fixed' },
};

/** The checklist status of a finding, unless it's still open; notes show on hover. */
export function VerdictBadge({ fingerprint }: { fingerprint?: string }) {
  const item = useVerdict(fingerprint);
  if (!item || item.status === 'open') return null;
  const { color, label } = LABELS[item.status];
  const badge = (
    <Badge color={color} size="xs" variant="outline">
      {label}
    </Badge>
  );
  if (!item.notes) return badge;
  return (
    <Tooltip label={item.notes} multiline style={{ whiteSpace: 'pre-line' }} w={320}>
      {badge}
    </Tooltip>
  );
}
