import { NormalizedFinding } from '../policy/types';
import { LineIndex } from '../scanner/detectors/base';

export interface RedactTextOptions {
  truncated?: boolean;
  maxPayloadBytes?: number;
  timedOut?: boolean;
}

export interface RedactTextResult {
  redacted: boolean;
  text: string;
  redactedCount: number;
}

interface OffsetSpan {
  startOffset: number;
  endOffset: number;
  detectorNames: string[];
  maskedPreviews: string[];
}

function clampOffset(offset: number, maxLen: number): number {
  if (!Number.isFinite(offset) || offset < 0) {
    return 0;
  }
  if (offset > maxLen) {
    return maxLen;
  }
  return offset;
}

function buildLineStarts(text: string): number[] {
  const lineIndex = new LineIndex(text);
  const count = lineIndex.totalLines();
  const starts: number[] = [0];
  let idx = 0;
  for (let i = 0; i < text.length && starts.length < count; i++) {
    if (text[i] === '\n') {
      idx = i + 1;
      starts.push(idx);
    }
  }
  return starts;
}

/**
 * Safely maps normalized finding ranges (UTF-16 line/character coordinates) into
 * in-place redacted text for `PostToolUse` `overwriteResult`, without storing or exposing
 * raw secret substrings.
 *
 * Handles:
 * - Multiline findings (e.g., PEM private key blocks)
 * - Overlapping and adjacent spans (merged cleanly in sorted order)
 * - CRLF (`\r\n`) and LF line endings preserved outside redacted spans
 * - Unicode / surrogate pairs (JS UTF-16 code-unit coordinates match LineIndex directly)
 * - Oversized truncated scans (withholds unscanned tail with an explicit notice)
 * - Custom-regex worker timeouts (withholds the entire result because full scan did not finish)
 */
export function redactTextFindings(
  rawText: string,
  findings: NormalizedFinding[],
  options?: RedactTextOptions
): RedactTextResult {
  const text = typeof rawText === 'string' ? rawText : '';

  // Acceptance policy: If the custom-regex worker timed out, the bounded prefix did not
  // complete its full configured scan — withhold the entire result.
  if (options?.timedOut) {
    return {
      redacted: true,
      redactedCount: findings.length,
      text: '[Leak Shield withheld tool output: custom-regex worker timed out before completing the configured scan.]',
    };
  }

  let workingText = text;
  let truncatedNotice = '';

  if (options?.truncated) {
    const maxBytes = options.maxPayloadBytes && options.maxPayloadBytes > 0
      ? options.maxPayloadBytes
      : Buffer.byteLength(text, 'utf8');
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      workingText = Buffer.from(text, 'utf8').subarray(0, maxBytes).toString('utf8');
    }
    truncatedNotice = `\n\n[Leak Shield: tool output exceeded maxPayloadBytes (${maxBytes} bytes); unscanned tail withheld before model consumption.]`;
  }

  if (!findings || findings.length === 0) {
    if (truncatedNotice) {
      return {
        redacted: true,
        redactedCount: 0,
        text: `${workingText}${truncatedNotice}`,
      };
    }
    return {
      redacted: false,
      redactedCount: 0,
      text: workingText,
    };
  }

  const lineStarts = buildLineStarts(workingText);
  const maxLen = workingText.length;

  const spans: OffsetSpan[] = [];
  for (const f of findings) {
    const startLine = Math.min(Math.max(0, f.range.startLine), lineStarts.length - 1);
    const endLine = Math.min(Math.max(0, f.range.endLine), lineStarts.length - 1);
    const startOffset = clampOffset(lineStarts[startLine] + Math.max(0, f.range.startCharacter), maxLen);
    const endOffset = clampOffset(lineStarts[endLine] + Math.max(0, f.range.endCharacter), maxLen);

    if (endOffset <= startOffset) {
      continue;
    }

    spans.push({
      startOffset,
      endOffset,
      detectorNames: [f.detectorName],
      maskedPreviews: [f.matchedValueMasked],
    });
  }

  if (spans.length === 0) {
    return {
      redacted: Boolean(truncatedNotice),
      redactedCount: 0,
      text: `${workingText}${truncatedNotice}`,
    };
  }

  // Sort by start offset ascending, then wider spans first
  spans.sort((a, b) => {
    if (a.startOffset !== b.startOffset) {
      return a.startOffset - b.startOffset;
    }
    return b.endOffset - a.endOffset;
  });

  // Merge overlapping spans cleanly so tail bytes of overlapping secrets are never leaked
  const merged: OffsetSpan[] = [];
  for (const current of spans) {
    const prev = merged[merged.length - 1];
    if (!prev || current.startOffset >= prev.endOffset) {
      merged.push({
        startOffset: current.startOffset,
        endOffset: current.endOffset,
        detectorNames: [...current.detectorNames],
        maskedPreviews: [...current.maskedPreviews],
      });
    } else {
      prev.endOffset = Math.max(prev.endOffset, current.endOffset);
      for (const name of current.detectorNames) {
        if (!prev.detectorNames.includes(name)) {
          prev.detectorNames.push(name);
        }
      }
      for (const preview of current.maskedPreviews) {
        if (!prev.maskedPreviews.includes(preview)) {
          prev.maskedPreviews.push(preview);
        }
      }
    }
  }

  const parts: string[] = [];
  let cursor = 0;

  for (const span of merged) {
    if (span.startOffset > cursor) {
      parts.push(workingText.slice(cursor, span.startOffset));
    }
    const label = span.detectorNames.join(' / ');
    const preview = span.maskedPreviews.join(', ');
    parts.push(`[REDACTED by Leak Shield: ${label} (${preview})]`);
    cursor = span.endOffset;
  }

  if (cursor < workingText.length) {
    parts.push(workingText.slice(cursor));
  }

  return {
    redacted: true,
    redactedCount: merged.length,
    text: `${parts.join('')}${truncatedNotice}`,
  };
}
