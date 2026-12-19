import { registeredDomain } from "./registeredDomain";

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

/** What the page script hands back to the popup. Host names stay in the extension: only the
 * PageFeatures made from them (toPageFeatures) are ever shown or sent. */
export type PageStructure = {
  page_host: string;
  forms: (Omit<PageForm, "action_same_registered_domain"> & { action_host: string })[];
  link_hosts: string[];
  has_hidden_frame: boolean;
};

const MAX_LINKS = 1_000_000;

/** Runs in the page through chrome.scripting.executeScript, which sends only this function's
 * source: everything it uses must be defined inside it. `doc` null means the page's document.
 * With `expectedHref`, returns null unless the page is still at that address. */
export function collectPageStructure(doc: Document | null, pageUrl: string, expectedHref?: string): PageStructure | null {
  const d = doc ?? document;
  if (expectedHref !== undefined && d.location?.href !== expectedHref) return null;
  const MAX_ITEMS = 20;
  const MAX_LINK_HOSTS = 1_000_000;
  const KNOWN: string[] = ["text", "password", "email", "tel", "hidden", "search", "number"];
  // Relative addresses resolve against the document's base URL, as the browser does, so a
  // <base href> cannot hide where a form posts. An unusable base (about:blank) falls back to pageUrl.
  const parse = (href: string): URL | null => {
    try {
      return new URL(href, d.baseURI);
    } catch {
      try {
        return new URL(href, pageUrl);
      } catch {
        return null;
      }
    }
  };

  const forms = Array.from(d.forms)
    .slice(0, MAX_ITEMS)
    .map((form) => {
      const action = parse(form.getAttribute("action") || pageUrl);
      const proto = action?.protocol;
      const scheme: PageForm["action_scheme"] = proto === "http:" ? "http" : proto === "https:" ? "https" : "other";
      // form.elements includes inputs tied by form="id" from anywhere in the document.
      const inputs = Array.from(form.elements).filter((e): e is HTMLInputElement => e.tagName === "INPUT");
      return {
        method: (form.method === "post" ? "post" : "get") as PageForm["method"],
        action_scheme: scheme,
        action_host: action?.hostname ?? "",
        has_password_field: inputs.some((i) => i.type === "password"),
        field_types: inputs.slice(0, MAX_ITEMS).map((i) => (KNOWN.includes(i.type) ? i.type : "other") as FieldType),
      };
    });

  const link_hosts: string[] = [];
  for (const a of Array.from(d.querySelectorAll("a[href]"))) {
    if (link_hosts.length >= MAX_LINK_HOSTS) break;
    const target = parse(a.getAttribute("href") ?? "");
    if (target && (target.protocol === "http:" || target.protocol === "https:")) link_hosts.push(target.hostname);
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
    page_host: parse(pageUrl)?.hostname ?? "",
    forms,
    link_hosts,
    has_hidden_frame: Array.from(d.querySelectorAll("iframe, frame")).some(hidden),
  };
}

/** Same registered domain by the Public Suffix List; hosts without one (IP addresses, single
 * labels) compare as whole host names. */
export function toPageFeatures(s: PageStructure): PageFeatures {
  const site = (host: string) => registeredDomain(host) ?? host.toLowerCase();
  const page = site(s.page_host);
  const links = Math.min(s.link_hosts.length, MAX_LINKS);
  return {
    forms: s.forms.map(({ action_host, ...form }) => ({
      method: form.method,
      // A non-web action (mailto:, javascript:) sends nothing to another web site.
      action_same_registered_domain: form.action_scheme === "other" || site(action_host) === page,
      action_scheme: form.action_scheme,
      has_password_field: form.has_password_field,
      field_types: form.field_types,
    })),
    link_count: links,
    external_link_count: s.link_hosts.slice(0, links).filter((h) => site(h) !== page).length,
    has_hidden_frame: s.has_hidden_frame,
  };
}

export function collectPageFeatures(doc: Document, pageUrl: string): PageFeatures {
  return toPageFeatures(collectPageStructure(doc, pageUrl)!);
}
