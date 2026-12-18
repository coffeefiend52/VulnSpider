// Applies the saved colour scheme before the page first paints, so a reload
// in light mode doesn't flash dark first. Mantine does the same once React
// starts; this only gets there sooner. A file rather than an inline script,
// because the Content-Security-Policy (nginx) allows only scripts from the
// app's own origin. The key and default match main.tsx's MantineProvider.
try {
  var stored = window.localStorage.getItem('mantine-color-scheme-value');
  var scheme = stored === 'light' || stored === 'dark' ? stored : 'dark';
  document.documentElement.setAttribute('data-mantine-color-scheme', scheme);
} catch {
  // No localStorage (e.g. blocked): Mantine falls back to dark.
}
