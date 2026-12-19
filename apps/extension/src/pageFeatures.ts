/** The Task 7 schema (backend/tervon/api/routes/analyses.py PageFeatures): structure only,
 * never a title, text or URL. */
export type FieldType = "text" | "password" | "email" | "tel" | "hidden" | "search" | "number" | "other";

export type PageForm = {
  method: "get" | "post";
  action_same_registered_domain: boolean;
  action_scheme: "http" | "https" | "other";
  has_password_field: boolean;
  field_types: FieldType[];
};

export type PageFeatures = {
  forms: PageForm[];
  link_count: number;
  external_link_count: number;
  has_hidden_frame: boolean;
};

/** Runs in the page through chrome.scripting.executeScript, which sends only this function's
 * source: everything it uses must be defined inside it. `doc` null means the page's document. */
export function collectPageFeatures(doc: Document | null, pageUrl: string): PageFeatures {
  const d = doc ?? document;
  const MAX_ITEMS = 20;
  const MAX_LINKS = 1_000_000;
  const KNOWN: string[] = ["text", "password", "email", "tel", "hidden", "search", "number"];

  // shortcut: last two labels (three under a short second level such as co.uk) instead of the
  // Public Suffix List the backend uses; upgrade if page rules need exact eTLD+1 (x.github.io).
  const registered = (host: string): string => {
    const labels = host.toLowerCase().replace(/\.$/, "").split(".");
    if (labels.length <= 2 || /^\d+$/.test(labels[labels.length - 1])) return labels.join(".");
    const short = labels[labels.length - 1].length === 2 && labels[labels.length - 2].length <= 3;
    return labels.slice(short ? -3 : -2).join(".");
  };
  const parse = (href: string): URL | null => {
    try {
      return new URL(href, pageUrl);
    } catch {
      return null;
    }
  };
  const page = registered(parse(pageUrl)?.hostname ?? "");

  const forms: PageForm[] = Array.from(d.forms)
    .slice(0, MAX_ITEMS)
    .map((form) => {
      const action = parse(form.getAttribute("action") || pageUrl);
      const proto = action?.protocol;
      const scheme = proto === "http:" ? "http" : proto === "https:" ? "https" : "other";
      const inputs = Array.from(form.querySelectorAll("input"));
      return {
        method: form.method === "post" ? "post" : "get",
        // A non-web action (mailto:, javascript:) sends nothing to another web site.
        action_same_registered_domain: scheme === "other" || registered(action?.hostname ?? "") === page,
        action_scheme: scheme,
        has_password_field: inputs.some((i) => i.type === "password"),
        field_types: inputs.slice(0, MAX_ITEMS).map((i) => (KNOWN.includes(i.type) ? i.type : "other") as FieldType),
      };
    });

  let links = 0;
  let external = 0;
  for (const a of Array.from(d.querySelectorAll("a[href]"))) {
    const target = parse(a.getAttribute("href") ?? "");
    if (!target || (target.protocol !== "http:" && target.protocol !== "https:")) continue;
    links++;
    if (registered(target.hostname) !== page) external++;
  }

  const hidden = (f: Element): boolean => {
    const style = d.defaultView?.getComputedStyle(f);
    const tiny = (v: string | null) => v !== null && v.trim() !== "" && Number.parseFloat(v) <= 1;
    return (
      f.hasAttribute("hidden") ||
      tiny(f.getAttribute("width")) ||
      tiny(f.getAttribute("height")) ||
      style?.display === "none" ||
      style?.visibility === "hidden"
    );
  };

  return {
    forms,
    link_count: Math.min(links, MAX_LINKS),
    external_link_count: Math.min(external, MAX_LINKS),
    has_hidden_frame: Array.from(d.querySelectorAll("iframe, frame")).some(hidden),
  };
}
