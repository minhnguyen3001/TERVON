// The backend's committed Public Suffix List, bundled as text at build time (vitest `?raw`,
// build.mjs plugin), so the two can never differ. Same algorithm as
// backend/tervon/intake/domains.py registered_domain; registeredDomain.cases.json pins agreement.
import PUBLIC_SUFFIX_LIST from "../../../backend/tervon/intake/public_suffix_list.dat?raw";

export { PUBLIC_SUFFIX_LIST };

type Rules = { rules: Set<string>; wildcards: Set<string>; exceptions: Set<string> };
let parsed: Rules | null = null;

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** Lowercase A-label form, or null if not a valid host name (the backend's IDNA check rejects
 * `_`, empty labels and labels starting or ending with a hyphen; the URL parser does not). */
function toAscii(host: string): string | null {
  let ascii: string;
  try {
    ascii = new URL(`http://${host}/`).hostname;
  } catch {
    return null;
  }
  return ascii.split(".").every((l) => LABEL.test(l)) ? ascii : null;
}

function load(): Rules {
  const r: Rules = { rules: new Set(), wildcards: new Set(), exceptions: new Set() };
  for (const line of PUBLIC_SUFFIX_LIST.split("\n")) {
    let rule = line.trim().split(/\s/, 1)[0];
    if (!rule || rule.startsWith("//")) continue;
    let target = r.rules;
    if (rule.startsWith("!")) [target, rule] = [r.exceptions, rule.slice(1)];
    else if (rule.startsWith("*.")) [target, rule] = [r.wildcards, rule.slice(2)];
    const ascii = /^[\x00-\x7f]*$/.test(rule) ? rule : toAscii(rule);
    if (ascii !== null) target.add(ascii);
  }
  return r;
}

/** The registrable domain (`a.b.co.uk` -> `b.co.uk`), lowercase A-labels; null for IP
 * addresses, bare public suffixes, single labels and invalid names. */
export function registeredDomain(host: string): string | null {
  host = host.replace(/^\[/, "").replace(/\]$/, "").replace(/\.+$/, "");
  if (!host || host.includes(":")) return null; // empty or IPv6
  const ascii = toAscii(host);
  if (ascii === null) return null;
  const labels = ascii.split(".");
  if (/^\d+$/.test(labels[labels.length - 1])) return null; // an IPv4 form, never a name
  const { rules, wildcards, exceptions } = (parsed ??= load());
  let suffix = 1; // the default rule "*"
  for (let i = 0; i < labels.length; i++) {
    const candidate = labels.slice(i).join(".");
    if (exceptions.has(candidate)) {
      suffix = labels.length - i - 1;
      break;
    }
    if (rules.has(candidate) || (i + 1 < labels.length && wildcards.has(labels.slice(i + 1).join(".")))) {
      suffix = labels.length - i;
      break;
    }
  }
  return suffix < labels.length ? labels.slice(-suffix - 1).join(".") : null;
}
