import { ActionIcon, Tooltip, useComputedColorScheme, useMantineColorScheme } from '@mantine/core';
import { IconMoon, IconSun } from '@tabler/icons-react';

/**
 * Switches between dark and light mode. Mantine keeps the choice in
 * localStorage, and public/color-scheme.js applies it before the page first
 * paints, so a reload doesn't flash the other scheme.
 */
export function ColorSchemeToggle() {
  const { setColorScheme } = useMantineColorScheme();
  const current = useComputedColorScheme('dark');
  const next = current === 'dark' ? 'light' : 'dark';
  const label = `Switch to ${next} mode`;
  const Icon = current === 'dark' ? IconSun : IconMoon;

  return (
    <Tooltip label={label}>
      <ActionIcon
        aria-label={label}
        className="header-link"
        color="gray"
        onClick={() => setColorScheme(next)}
        size="lg"
        variant="subtle"
      >
        <Icon size={18} />
      </ActionIcon>
    </Tooltip>
  );
}
