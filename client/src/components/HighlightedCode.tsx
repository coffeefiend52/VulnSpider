import { Code } from '@mantine/core';
import { Fragment, useMemo } from 'react';

import { type HighlightLanguage, highlightLines, type Segment } from '../utils/highlight';

/** One line's segments, as text (never HTML: the code is from the scanned site). */
export function HighlightedLine({ segments }: { segments: Segment[] }) {
  return segments.map((segment, i) =>
    segment.className ? (
      <span className={segment.className} key={i}>
        {segment.text}
      </span>
    ) : (
      <Fragment key={i}>{segment.text}</Fragment>
    ),
  );
}

interface HighlightedCodeProps {
  code: string;
  language: HighlightLanguage;
}

/** A syntax-highlighted code block, for a finding's snippet. */
export function HighlightedCode({ code, language }: HighlightedCodeProps) {
  const lines = useMemo(() => highlightLines(code, language), [code, language]);
  return (
    <Code block className="highlighted-code">
      {lines.map((segments, i) => (
        <Fragment key={i}>
          {i > 0 && '\n'}
          <HighlightedLine segments={segments} />
        </Fragment>
      ))}
    </Code>
  );
}
