import { describe, expect, test } from "vitest";
import { sanitizeUrl } from "./sanitize";

const TOKEN = "aGVsbG8gd29ybGQ0MjQyNDI0Mg"; // 26 characters of [A-Za-z0-9_-]

describe("sanitizeUrl", () => {
  test("test_sanitize_drops_fragment", () => {
    expect(sanitizeUrl("https://example.test/path?a=1#access_token=abc")).toBe("https://example.test/path?a=1");
    expect(sanitizeUrl("https://example.test/#")).toBe("https://example.test/");
  });

  test("test_sanitize_redacts_token_like_query_values_keeps_names", () => {
    expect(sanitizeUrl(`https://example.test/r?session=${TOKEN}&page=2&code=${TOKEN.slice(0, 23)}`)).toBe(
      `https://example.test/r?session=[redacted]&page=2&code=${TOKEN.slice(0, 23)}`,
    );
    expect(sanitizeUrl("https://example.test/?k=abc_DEF-123456789012345678901&flag")).toBe(
      "https://example.test/?k=[redacted]&flag",
    );
    // Credentials in the address are never sent.
    expect(sanitizeUrl("https://user:pw@example.test/")).toBe("https://example.test/");
  });

  test("test_sanitize_keeps_redirect_url_parameter_value_when_not_token_like", () => {
    const raw = "https://example.test/login?next=https://other.test/account/settings&lang=en";
    expect(sanitizeUrl(raw)).toBe(raw);
    const encoded = "https://example.test/login?redirect_uri=https%3A%2F%2Fother.test%2Faccount%2Fsettings";
    expect(sanitizeUrl(encoded)).toBe(encoded);
    // A long plain word is not a token.
    const word = "https://example.test/?topic=internationalization-and-localization";
    expect(sanitizeUrl(word)).toBe(word);
  });

  test("test_sanitize_rejects_non_http_pages", () => {
    for (const raw of [
      "chrome://settings/",
      "file:///etc/passwd",
      "about:blank",
      "chrome-extension://abc/popup.html",
      "javascript:alert(1)",
      "data:text/html,hi",
      "ftp://example.test/",
      "not a url",
      "",
    ]) {
      expect(sanitizeUrl(raw)).toBe("");
    }
    expect(sanitizeUrl("http://example.test/")).toBe("http://example.test/");
  });
});
