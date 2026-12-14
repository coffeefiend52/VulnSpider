import { Badge } from '@mantine/core';

import type { SeverityLevel } from '../types';

import { SEVERITY_COLORS } from '../utils/severity';

interface SeverityBadgeProps {
  severity: SeverityLevel;
}

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  return (
    <Badge color={SEVERITY_COLORS[severity]} size="sm" variant="filled">
      {severity.toUpperCase()}
    </Badge>
  );
}
