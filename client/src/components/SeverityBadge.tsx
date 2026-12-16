import { Badge, type BadgeProps } from '@mantine/core';

import type { SeverityLevel } from '../types';

import { SEVERITY_COLORS, SEVERITY_LABELS } from '../utils/severity';

interface SeverityBadgeProps {
  severity: SeverityLevel;
  size?: BadgeProps['size'];
}

/**
 * A severity, tinted rather than solid: a card's coloured edge already
 * carries the colour, so the badge needn't shout as well. .severity-badge
 * (App.css) makes the tint stronger than Mantine's light variant.
 */
export function SeverityBadge({ severity, size = 'sm' }: SeverityBadgeProps) {
  return (
    <Badge
      className="severity-badge"
      color={SEVERITY_COLORS[severity]}
      data-severity={severity}
      size={size}
      variant="light"
    >
      {SEVERITY_LABELS[severity]}
    </Badge>
  );
}
