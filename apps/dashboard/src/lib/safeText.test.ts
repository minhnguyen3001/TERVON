import { describe, expect, it } from "vitest";
import { safeText } from "./safeText";

describe("safeText", () => {
  it("leaves ordinary text alone", () => {
    expect(safeText("hello, world é 漢字")).toMatchObject({ text: "hello, world é 漢字", truncated: false });
  });

  it("shows bidi overrides and isolates as visible escapes", () => {
    const { text } = safeText("invoice‮fdp.exe ‪‫‬‭ ⁦⁧⁨⁩ ‎‏");
    expect(text).toBe(
      "invoice\\u202Efdp.exe \\u202A\\u202B\\u202C\\u202D \\u2066\\u2067\\u2068\\u2069 \\u200E\\u200F",
    );
    expect(text).not.toMatch(/[‪-‮⁦-⁩‎‏]/);
  });

  it("shows zero-width characters and the BOM as visible escapes", () => {
    expect(safeText("pay​pal‌‍﻿").text).toBe("pay\\u200Bpal\\u200C\\u200D\\uFEFF");
  });

  it("escapes newlines and other control characters in single-line mode", () => {
    expect(safeText("a\nb\r\tc\u0000\u001B[31m\u007F ").text).toBe(
      "a\\u000Ab\\u000D\\u0009c\\u0000\\u001B[31m\\u007F\\u2028",
    );
  });

  it("keeps newlines and tabs in multiline mode but still escapes the rest", () => {
    expect(safeText("line1\r\nline2\n\tx‮\u0007", { multiline: true }).text).toBe(
      "line1\nline2\n\tx\\u202E\\u0007",
    );
  });

  it("escapes astral format characters and lone surrogates", () => {
    expect(safeText("x\u{E0041}y\uD800z").text).toBe("x\\u{E0041}y\\uD800z");
  });

  it("truncates very long strings with an ellipsis and reports the full length", () => {
    const long = "A".repeat(100_000);
    const out = safeText(long, { max: 50 });
    expect(out.truncated).toBe(true);
    expect(out.length).toBe(100_000);
    expect(out.text).toBe("A".repeat(50) + "…");
  });

  it("does not split a surrogate pair when truncating", () => {
    const out = safeText("ab😀cd", { max: 3 });
    expect(out.text).toBe("ab…");
  });

  it("does not truncate when max is not reached", () => {
    expect(safeText("abc", { max: 3 })).toEqual({ text: "abc", truncated: false, length: 3 });
  });

  it("test_safe_text_covers_invisible_letters", () => {
    // Hangul fillers, braille blank, variation selectors (BMP and astral), combining grapheme joiner.
    expect(safeText("a\u115Fb\u3164c\u2800d\u1160e\uFFA0f").text).toBe(
      "a\\u115Fb\\u3164c\\u2800d\\u1160e\\uFFA0f",
    );
    expect(safeText("x\uFE0Fy\u{E0100}z\u034F").text).toBe("x\\uFE0Fy\\u{E0100}z\\u034F");
    // A long run of combining marks: the first three stay, the rest are shown as escapes.
    const run = safeText("e" + "\u0301".repeat(6)).text;
    expect(run).toBe("e\u0301\u0301\u0301" + "\\u0301".repeat(3));
    // Ordinary accents and short mark sequences are untouched.
    expect(safeText("é e\u0301\u0323 हिन्दी").text).toBe("é e\u0301\u0323 हिन्दी");
  });
});
