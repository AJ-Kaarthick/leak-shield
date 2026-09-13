import { FindingRange } from '../../types';

export class LineIndex {
  private lineStarts: number[];

  constructor(text: string) {
    const starts = [0];
    for (let i = 0; i < text.length; i++) {
      if (text[i] === '\n') {
        starts.push(i + 1);
      }
    }
    this.lineStarts = starts;
  }

  public getPosition(index: number): { line: number; character: number } {
    if (index < 0) {
      return { line: 0, character: 0 };
    }

    let low = 0;
    let high = this.lineStarts.length - 1;

    while (low <= high) {
      const mid = Math.floor((low + high) / 2);
      if (this.lineStarts[mid] <= index) {
        if (mid === this.lineStarts.length - 1 || this.lineStarts[mid + 1] > index) {
          return {
            line: mid,
            character: index - this.lineStarts[mid],
          };
        }
        low = mid + 1;
      } else {
        high = mid - 1;
      }
    }

    return { line: 0, character: 0 };
  }

  public getRange(startIndex: number, endIndex: number): FindingRange {
    const start = this.getPosition(startIndex);
    const end = this.getPosition(endIndex);
    return {
      startLine: start.line,
      startCharacter: start.character,
      endLine: end.line,
      endCharacter: end.character,
    };
  }

  public getLineContent(lineNumber: number, text: string): string {
    if (lineNumber < 0 || lineNumber >= this.lineStarts.length) {
      return '';
    }
    const start = this.lineStarts[lineNumber];
    const end = lineNumber + 1 < this.lineStarts.length ? this.lineStarts[lineNumber + 1] : text.length;
    return text.substring(start, end).replace(/\r?\n$/, '');
  }

  public totalLines(): number {
    return this.lineStarts.length;
  }
}

/**
 * Checks if a line or file contains an ignore directive like:
 * // leak-shield-ignore
 * /* leak-shield-ignore * /
 * # leak-shield-ignore
 */
export function isLineIgnored(lineText: string): boolean {
  return /leak[-_]?shield[-_]?ignore/i.test(lineText);
}

export function isFileIgnored(text: string): boolean {
  // Check the first 5 lines for a file-level ignore directive
  const lines = text.split(/\r?\n/, 5);
  return lines.some((l) => /leak[-_]?shield[-_]?ignore[-_]?file/i.test(l));
}
