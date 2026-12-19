const TOKEN_LIKE = /^[A-Za-z0-9_-]{24,}$/;
// Words of letters (each lowercase, or capitalised) joined by - or _: long, but not a secret.
const PLAIN_WORDS = /^[A-Za-z][a-z]*(?:[-_][A-Za-z][a-z]*)*$/;

/** The address the plug-in may send: http(s) only, no fragment, no user:password, and any query
 * value that looks like a token replaced by "[redacted]". Every other byte is kept as it was.
 * Returns "" for anything else (chrome://, file://, about:, unparseable). */
export function sanitizeUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return "";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return "";
  url.hash = "";
  url.username = "";
  url.password = "";
  if (url.search) {
    // Raw (still encoded) pairs: token characters never need encoding, so raw equals decoded for them.
    url.search = url.search
      .slice(1)
      .split("&")
      .map((pair) => {
        const eq = pair.indexOf("=");
        if (eq < 0) return pair;
        const value = pair.slice(eq + 1);
        return TOKEN_LIKE.test(value) && !PLAIN_WORDS.test(value) ? `${pair.slice(0, eq)}=[redacted]` : pair;
      })
      .join("&");
  }
  return url.href;
}
