import { createTheme, MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/inter';
// Layered, so the app's own CSS (unlayered) always wins over Mantine's
// without needing !important.
import '@mantine/core/styles.layer.css';
import '@mantine/notifications/styles.layer.css';

import App from './App.tsx';

const theme = createTheme({
  colors: {
    // Every surface, border and grey text, in the app's CSS and in Mantine's
    // own components alike. Lightest to darkest; Mantine reads 0 as text,
    // 2 as dimmed text, 4 as borders, 6 as inputs and 7 as the body.
    dark: [
      '#D4D4D8',
      '#B4B4BB',
      '#8E8E96',
      '#6B6B73',
      '#3F3F46',
      '#34343B',
      '#2A2A30',
      '#212126',
      '#18181C',
      '#111114',
    ],
    // The accent: buttons, links, the selected item and focus rings, never
    // whole surfaces. Lightest to darkest; shade 6 is the accent itself.
    forest: [
      '#E6F4EE',
      '#CDE9DD',
      '#A3D6C0',
      '#76C1A1',
      '#4FAA85',
      '#389570',
      '#2B7A5E',
      '#22644D',
      '#1A4D3C',
      '#11362A',
    ],
  },
  defaultRadius: 'md',
  fontFamily: "'Inter Variable', system-ui, -apple-system, 'Segoe UI', sans-serif",
  fontFamilyMonospace: "ui-monospace, 'Cascadia Code', 'SF Mono', Consolas, monospace",
  headings: { fontWeight: '600' },
  primaryColor: 'forest',
  // Applies to every colour's filled variant, e.g. severity badges.
  primaryShade: 6,
});

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <MantineProvider defaultColorScheme="dark" theme={theme}>
      <Notifications position="bottom-center" />
      <App />
    </MantineProvider>
  </StrictMode>,
);
