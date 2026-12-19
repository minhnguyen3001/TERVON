import { safeText } from "../../dashboard/src/lib/safeText";
import { ClientError, TervonClient } from "./client";
import { collectPageStructure, toPageFeatures, type PageFeatures } from "./pageFeatures";
import { sanitizeUrl } from "./sanitize";

// The website's fixed wording (dashboard VerdictBanner and ResultsView; a test keeps them equal).
// Never the word "safe": a clean result only says no rule matched.
export const VERDICT_TITLES = {
  dangerous: "This looks dangerous",
  suspicious: "This looks suspicious",
  no_rule_matched: "No rule matched",
} as const;

const NOT_WEB = "TERVON can only check web pages (addresses starting with http or https).";
const UNEXPECTED = "Something went wrong. Please try again.";
const NOT_FINISHED = "The analysis did not finish.";
const TOO_LONG = "The check is taking longer than expected. Please try again later.";
const TERMINAL = ["succeeded", "failed", "expired"];
const MAX_POLLS = 300;
const MAX_ADDRESS = 2048; // the backend's longest accepted address
const TOO_LONG_ADDRESS = `This address is longer than ${MAX_ADDRESS} characters, the most TERVON accepts, so it cannot be sent.`;
const TAB_CHANGED = "This tab now shows a different page. Close this window and try again.";

export type PopupClient = Pick<TervonClient, "startSession" | "analyzeUrl" | "analyzePage" | "getResult">;

export type PopupOptions = {
  /** The raw page or link address; `tabId` only for the toolbar button (a page to read from). */
  target: { url: string; tabId?: number };
  server: string;
  client: PopupClient;
  collect: (tabId: number, url: string) => Promise<PageFeatures>;
  /** The tab's address now, read again before its structure is collected. */
  currentUrl: (tabId: number) => Promise<string>;
  pollMs?: number;
};

/** An element whose only content is a text node. Nothing here ever parses HTML. */
function el<K extends keyof HTMLElementTagNameMap>(tag: K, text = "", attrs: Record<string, string> = {}) {
  const node = document.createElement(tag);
  node.textContent = text;
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}

function button(text: string, onClick: () => void): HTMLButtonElement {
  const b = el("button", text, { type: "button" });
  b.addEventListener("click", onClick);
  return b;
}

const str = (v: unknown): string | null => (typeof v === "string" ? v : null);
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((s): s is string => typeof s === "string") : []);
const isVerdict = (v: unknown): v is keyof typeof VERDICT_TITLES => typeof v === "string" && Object.hasOwn(VERDICT_TITLES, v);

/** Preview first; send only on a button press; then poll and show the result. */
export function startPopup(root: HTMLElement, opts: PopupOptions): void {
  const { target, server, client, collect, currentUrl, pollMs = 1000 } = opts;
  const show = (...nodes: Node[]) => root.replaceChildren(...nodes);
  const url = sanitizeUrl(target.url);
  if (!url) {
    show(el("p", NOT_WEB));
    return;
  }

  const where = [
    el("p", "Address to send:"),
    el("code", url, { "data-testid": "address" }),
    el("p", "TERVON server:"),
    el("code", server, { "data-testid": "server" }),
    el("p", "Do not send private pages.", { class: "warn" }),
  ];

  const send = (submit: () => Promise<string>) => void run(submit);

  async function run(submit: () => Promise<string>): Promise<void> {
    const status = el("p", "Checking with TERVON…", { role: "status" });
    show(status);
    try {
      let id: string;
      try {
        id = await submit();
      } catch (e) {
        if (!(e instanceof ClientError && e.status === 401)) throw e;
        status.textContent = "Starting a demo session…";
        await client.startSession();
        status.textContent = "Checking with TERVON…";
        id = await submit();
      }
      for (let n = 0; n < MAX_POLLS; n++) {
        const result = (await client.getResult(id)) as Record<string, unknown> | null;
        if (result && TERMINAL.includes(str(result.status) ?? "")) return showResult(result);
        await new Promise((r) => setTimeout(r, pollMs));
      }
      show(el("p", TOO_LONG, { role: "alert" }));
    } catch (e) {
      show(el("p", e instanceof ClientError ? e.message : UNEXPECTED, { role: "alert" }));
    }
  }

  function showResult(result: Record<string, unknown>): void {
    const status = str(result.status);
    if (status !== "succeeded") {
      show(el("p", safeText(str(result.error) ?? NOT_FINISHED).text, { role: "alert" }));
      return;
    }
    const details = el("section", "", { "aria-label": "Details" });
    const findings = Array.isArray(result.findings) ? (result.findings as Record<string, unknown>[]) : [];
    if (findings.length === 0) details.append(el("p", "No findings."));
    for (const f of findings) {
      const card = el("article");
      card.append(el("h4", safeText(str(f?.category) ?? "").text));
      const plain = str(f?.plain);
      if (plain) card.append(el("p", safeText(plain, { max: 500 }).text));
      card.append(el("pre", safeText(str(f?.evidence) ?? "", { max: 2000, multiline: true }).text));
      details.append(card);
    }
    if (!isVerdict(result.verdict)) {
      show(details);
      return;
    }

    const banner = el("section", "", { class: `banner ${result.verdict}`, tabindex: "-1" });
    banner.append(el("h2", VERDICT_TITLES[result.verdict]));
    const summary = str(result.verdict_summary);
    if (summary) banner.append(el("p", safeText(summary, { max: 500 }).text));
    const nodes: Node[] = [banner];
    const notChecked = strs(result.did_not_check);
    if (notChecked.length > 0) {
      const list = el("ul");
      list.append(...notChecked.map((item) => el("li", safeText(item).text)));
      nodes.push(el("h3", "What TERVON did not check"), list);
    }
    const toggle = button("Show details", () => {
      const open = toggle.getAttribute("aria-expanded") !== "true";
      toggle.setAttribute("aria-expanded", String(open));
      toggle.textContent = open ? "Hide details" : "Show details";
      if (open) toggle.after(details);
      else details.remove();
    });
    toggle.setAttribute("aria-expanded", "false");
    nodes.push(toggle);
    show(...nodes);
    banner.focus();
  }

  if (url.length > MAX_ADDRESS) {
    show(...where, el("p", TOO_LONG_ADDRESS, { role: "alert" }));
    return;
  }

  const sendAddress = button("Send address", () => send(() => client.analyzeUrl(url)));
  const actions: Node[] = [sendAddress];
  const tabId = target.tabId;
  if (tabId !== undefined) {
    actions.push(
      button("Also send the page's form and link structure", async () => {
        let features: PageFeatures;
        try {
          if (sanitizeUrl(await currentUrl(tabId)) !== url) {
            show(el("p", TAB_CHANGED, { role: "alert" }));
            return;
          }
          features = await collect(tabId, url);
        } catch {
          show(el("p", "Could not read this page's structure.", { role: "alert" }));
          return;
        }
        const payload = JSON.stringify({ url, page_features: features }, null, 2);
        const confirm = button("Send address and structure", () => send(() => client.analyzePage(url, features)));
        show(
          el("p", "This is exactly what will be sent to"),
          el("code", server),
          el("pre", payload, { "data-testid": "payload" }),
          el("p", "Do not send private pages.", { class: "warn" }),
          confirm,
        );
        confirm.focus();
      }),
    );
  }
  show(...where, ...actions);
  sendAddress.focus();
}

async function boot(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) return; // not the extension's popup page (tests)
  const link = new URLSearchParams(location.search).get("link");
  let target: PopupOptions["target"];
  if (link !== null) {
    target = { url: link };
  } else {
    // activeTab: the toolbar click lets this page see the current tab's address.
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    target = { url: tab?.url ?? "", tabId: tab?.id };
  }
  startPopup(root, {
    target,
    server: __TERVON_ORIGIN__,
    client: new TervonClient(__TERVON_ORIGIN__),
    currentUrl: async (tabId) => (await chrome.tabs.get(tabId)).url ?? "",
    collect: async (tabId, url) => {
      // Checked again here and inside the page script, so a navigation in between gives nothing.
      const href = (await chrome.tabs.get(tabId)).url ?? "";
      if (sanitizeUrl(href) !== url) throw new Error("tab changed");
      const [res] = await chrome.scripting.executeScript({
        target: { tabId },
        func: collectPageStructure,
        args: [null, url, href],
      });
      if (!res?.result) throw new Error("no result");
      return toPageFeatures(res.result);
    },
  });
}

void boot();
