/** The one place untrusted strings (indicator values, evidence, filenames, messages) are made
 * safe to show. Callers render the result only as a React text node: never as HTML, never as
 * an href. Control and format characters (bidi overrides and isolates, zero-width characters,
 * the BOM, line/paragraph separators, lone surrogates) become visible escapes like ‮,
 * so they can neither reorder nor hide text. */

// Cc control, Cf format (bidi, zero-width, BOM, tags), Zl/Zp separators, Cs lone surrogates.
// Also the letters and marks that draw nothing: Hangul fillers, braille blank, combining grapheme
// joiner, Mongolian and standard/astral variation selectors.
const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\u115F\u1160\u3164\uFFA0\u2800\u034F\u180B-\u180F\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu;
// Long runs of combining marks stack into an unreadable smear; past this many in a row they are escaped.
const MAX_MARK_RUN = 3;
const MARK_RUN = /\p{M}{4,}/gu;

export const DEFAULT_MAX = 300;

export type SafeText = { text: string; truncated: boolean; length: number };

function escape(c: string): string {
  const cp = c.codePointAt(0)!;
  const hex = cp.toString(16).toUpperCase();
  return cp > 0xffff ? `\\u{${hex}}` : `\\u${hex.padStart(4, "0")}`;
}

/** `multiline` keeps \n and \t (code and email bodies); `length` is the original length. */
export function safeText(
  value: string,
  { max = DEFAULT_MAX, multiline = false }: { max?: number; multiline?: boolean } = {},
): SafeText {
  const length = value.length;
  const truncated = length > max;
  let s = truncated ? value.slice(0, max) : value;
  // Do not leave half a surrogate pair at the cut.
  if (truncated && /[\uD800-\uDBFF]$/.test(s)) s = s.slice(0, -1);
  if (multiline) s = s.replace(/\r\n/g, "\n");
  s = s.replace(UNSAFE, (c) => (multiline && (c === "\n" || c === "\t") ? c : escape(c)));
  s = s.replace(MARK_RUN, (run) => {
    const marks = [...run];
    return marks.slice(0, MAX_MARK_RUN).join("") + marks.slice(MAX_MARK_RUN).map(escape).join("");
  });
  return { text: truncated ? s + "…" : s, truncated, length };
}
