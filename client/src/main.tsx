import {
  Badge,
  createTheme,
  defaultVariantColorsResolver,
  MantineProvider,
  parseThemeColor,
  type VariantColorsResolver,
} from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/inter';
// Layered, so the app's own CSS (unlayered) always wins over Mantine's
// without needing !important.
import '@mantine/core/styles.layer.css';
import '@mantine/notifications/styles.layer.css';

import App from './App.tsx';

/**
 * Mantine tints its light variant with shade 6, which for the accent is a
 * deep green that comes out murky on a dark background. The accent's light
 * variant (light buttons, "OK" badges) uses the brighter shade 5 instead.
 * The colours are CSS variables (App.css) so each colour scheme sets its own.
 */
const variantColorResolver: VariantColorsResolver = (input) => {
  const defaults = defaultVariantColorsResolver(input);
  const parsed = parseThemeColor({
    color: input.color || input.theme.primaryColor,
    theme: input.theme,
  });
  if (input.variant !== 'light' || parsed.color !== 'forest') return defaults;
  return {
    ...defaults,
    background: 'var(--accent-light-bg)',
    color: 'var(--accent-light-text)',
    hover: 'var(--accent-light-hover)',
  };
};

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
    // Shade 6 keeps white text above 4.5:1 contrast.
    forest: [
      '#E3F8EE',
      '#C4EFDA',
      '#93E0BC',
      '#5FCF9C',
      '#38BD82',
      '#25A06C',
      '#1D8159',
      '#186A4A',
      '#13533A',
      '#0D3B29',
    ],
    // Light mode's surfaces, borders and grey text, which Mantine draws from
    // gray: the cool neutral of the dark scale above, at the brightness of
    // Mantine's own gray.
    gray: [
      '#FAFAFA',
      '#F4F4F5',
      '#EBEBED',
      '#E0E0E3',
      '#D0D0D4',
      '#AEAEB4',
      '#87878F',
      '#4A4A51',
      '#36363B',
      '#212125',
    ],
  },
  components: {
    // Mantine's badges are uppercase and bold; in sentence case they read as
    // labels rather than warnings, and a row of them is quieter.
    Badge: Badge.extend({
      styles: { root: { fontWeight: 600, letterSpacing: 0, textTransform: 'none' } },
    }),
  },
  defaultRadius: 'md',
  fontFamily: "'Inter Variable', system-ui, -apple-system, 'Segoe UI', sans-serif",
  fontFamilyMonospace: "ui-monospace, 'Cascadia Code', 'SF Mono', Consolas, monospace",
  headings: { fontWeight: '600' },
  primaryColor: 'forest',
  // Applies to every colour's filled variant, e.g. primary buttons.
  primaryShade: 6,
  // Every gap and margin in the app comes from this scale, in steps of 4px.
  // xxs is for things that belong together, like an icon and its label.
  spacing: {
    lg: '1.5rem',
    md: '1rem',
    sm: '0.75rem',
    xl: '2rem',
    xs: '0.5rem',
    xxs: '0.25rem',
  },
  variantColorResolver,
});

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <MantineProvider defaultColorScheme="dark" theme={theme}>
      <Notifications position="bottom-center" />
      <App />
    </MantineProvider>
  </StrictMode>,
);
