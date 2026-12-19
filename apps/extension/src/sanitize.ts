const TOKEN_LIKE = /^[A-Za-z0-9_-]{24,}$/;
// Words of letters (each lowercase, or capitalised) joined by - or _: long, but not a secret.
const PLAIN_WORDS = /^[A-Za-z][a-z]*(?:[-_][A-Za-z][a-z]*)*$/;
const PADDED = /^([A-Za-z0-9_-]{24,})(?:=|%3D){1,2}$/i; // base64 padding, raw or encoded
const JWT = /^([A-Za-z0-9_-]{10,})\.([A-Za-z0-9_-]{10,})\.([A-Za-z0-9_-]*)$/;
// Slashed codes such as Google's "4/0A...". ":" is excluded, so a value starting with a URL
// scheme (a redirect such as https://...) never matches; encoded redirects have no raw slash.
const SLASHED = /^(?=.*\/)[A-Za-z0-9_./-]{24,}$/;

const plain = (s: string) => s === "" || PLAIN_WORDS.test(s);

function secret(value: string): boolean {
  if (TOKEN_LIKE.test(value)) return !plain(value);
  const padded = PADDED.exec(value);
  if (padded) return !plain(padded[1]);
  const jwt = JWT.exec(value);
  if (jwt) return !jwt.slice(1).every(plain);
  if (SLASHED.test(value)) return !value.split(/[/.]/).every(plain);
  return false;
}

/** The address the plug-in may send: http(s) only, no fragment, no user:password, and any query
 * value (or value-less pair) that looks like a token replaced by "[redacted]". Every other byte is kept as it was.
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
        if (eq < 0) return TOKEN_LIKE.test(pair) && !plain(pair) ? "[redacted]" : pair;
        return secret(pair.slice(eq + 1)) ? `${pair.slice(0, eq)}=[redacted]` : pair;
      })
      .join("&");
  }
  return url.href;
}
