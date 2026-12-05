/**
 * Line numbers as text, with runs collapsed into ranges:
 * [93, 94, 95, 96, 97] → "lines 93–97", [3, 7, 8, 9, 12] → "lines 3, 7–9, 12".
 */
export function formatLines(lines: number[]): string {
  const sorted = [...new Set(lines)].sort((a, b) => a - b);
  if (sorted.length === 0) return '';

  const parts: string[] = [];
  let start = sorted[0];
  let end = start;
  for (const line of [...sorted.slice(1), Infinity]) {
    if (line === end + 1) {
      end = line;
      continue;
    }
    parts.push(start === end ? `${start}` : `${start}–${end}`);
    start = end = line;
  }
  return `${sorted.length === 1 ? 'line' : 'lines'} ${parts.join(', ')}`;
}
