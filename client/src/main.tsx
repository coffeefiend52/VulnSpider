import { createTheme, MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
// Layered, so the app's own CSS (unlayered) always wins over Mantine's
// without needing !important.
import '@mantine/core/styles.layer.css';
import '@mantine/notifications/styles.layer.css';

import App from './App.tsx';

const theme = createTheme({
  colors: {
    // Lightest to darkest. Shade 6 is the app's accent green.
    forest: [
      '#E8F5EB',
      '#DAF1DE',
      '#B5D9BF',
      '#8EB69B',
      '#5A8F7A',
      '#3B6F5E',
      '#235347',
      '#163832',
      '#0B2B26',
      '#051F20',
    ],
  },
  defaultRadius: 'md',
  fontFamilyMonospace: "ui-monospace, 'Cascadia Code', 'SF Mono', Consolas, monospace",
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
