import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { ClientError } from "./client";
import { startPopup, VERDICT_TITLES, type PopupClient } from "./popup";

const SERVER = "http://tervon.test";
const TOKEN = "aGVsbG8gd29ybGQ0MjQyNDI0Mg";
const RAW = `https://example.test/login?sid=${TOKEN}&next=/home#secret`;
const SENT = "https://example.test/login?sid=[redacted]&next=/home";
const FEATURES = { forms: [], link_count: 4, external_link_count: 1, has_hidden_frame: false };

let root: HTMLElement;
beforeEach(() => {
  root = document.createElement("main");
  document.body.replaceChildren(root);
});
afterEach(() => vi.restoreAllMocks());

function fakeClient(over: Partial<PopupClient> = {}): PopupClient {
  return {
    startSession: vi.fn(async () => {}),
    analyzeUrl: vi.fn(async () => "id-1"),
    analyzePage: vi.fn(async () => "id-1"),
    getResult: vi.fn(async () => ({ status: "queued" })),
    ...over,
  };
}

function button(name: string): HTMLButtonElement {
  const b = [...root.querySelectorAll("button")].find((x) => x.textContent === name);
  if (!b) throw new Error(`no button ${name}`);
  return b;
}

const tick = () => new Promise((r) => setTimeout(r, 0));

test("test_preview_shows_exact_payload", async () => {
  const client = fakeClient();
  const collect = vi.fn(async () => FEATURES);
  startPopup(root, { target: { url: RAW, tabId: 7 }, server: SERVER, client, collect, currentUrl: async () => RAW, pollMs: 0 });

  // Nothing is sent until a button is pressed.
  expect(client.analyzeUrl).not.toHaveBeenCalled();
  expect(collect).not.toHaveBeenCalled();
  expect(root.querySelector("[data-testid=address]")!.textContent).toBe(SENT);
  expect(root.querySelector("[data-testid=server]")!.textContent).toBe(SERVER);
  expect(root.textContent).toContain("Do not send private pages");
  expect(root.textContent).not.toContain("secret");
  expect(document.activeElement).toBe(button("Send address"));

  button("Also send the page's form and link structure").click();
  await tick();
  expect(collect).toHaveBeenCalledWith(7, SENT);
  const shown = root.querySelector("[data-testid=payload]")!.textContent!;
  expect(shown).toBe(JSON.stringify({ url: SENT, page_features: FEATURES }, null, 2));
  expect(client.analyzePage).not.toHaveBeenCalled();

  button("Send address and structure").click();
  await tick();
  expect(client.analyzePage).toHaveBeenCalledWith(SENT, FEATURES);
  const [url, features] = vi.mocked(client.analyzePage).mock.calls[0];
  expect({ url, page_features: features }).toEqual(JSON.parse(shown));
  expect(client.analyzeUrl).not.toHaveBeenCalled();
});

test("Send address sends only the sanitised address", async () => {
  const client = fakeClient();
  const collect = vi.fn();
  startPopup(root, { target: { url: RAW, tabId: 7 }, server: SERVER, client, collect, currentUrl: async () => RAW, pollMs: 0 });
  button("Send address").click();
  await tick();
  expect(client.analyzeUrl).toHaveBeenCalledWith(SENT);
  expect(collect).not.toHaveBeenCalled();
});

test("the page changed after the preview: nothing is read or sent", async () => {
  const client = fakeClient();
  const collect = vi.fn(async () => FEATURES);
  const currentUrl = vi.fn(async () => "https://example.test/elsewhere");
  startPopup(root, { target: { url: RAW, tabId: 7 }, server: SERVER, client, collect, currentUrl, pollMs: 0 });
  button("Also send the page's form and link structure").click();
  await tick();
  expect(currentUrl).toHaveBeenCalledWith(7);
  expect(collect).not.toHaveBeenCalled();
  expect(root.querySelector("[role=alert]")!.textContent).toBe(
    "This tab now shows a different page. Close this window and try again.",
  );
  expect(root.querySelector("button")).toBeNull();
});

test("an address over 2048 characters is shown but cannot be sent", () => {
  const long = `https://example.test/${"a/".repeat(1100)}`;
  startPopup(root, { target: { url: long, tabId: 7 }, server: SERVER, client: fakeClient(), collect: vi.fn(), currentUrl: async () => long, pollMs: 0 });
  expect(root.querySelector("[data-testid=address]")!.textContent).toBe(long);
  expect(root.textContent).toContain("This address is longer than 2048 characters, the most TERVON accepts, so it cannot be sent.");
  expect(root.querySelector("button")).toBeNull();
});

test("a link from the context menu has no page structure to send", () => {
  startPopup(root, { target: { url: RAW }, server: SERVER, client: fakeClient(), collect: vi.fn(), currentUrl: async () => RAW, pollMs: 0 });
  expect(root.textContent).not.toContain("Also send");
});

test("a non-web page offers nothing to send", () => {
  startPopup(root, { target: { url: "chrome://settings" }, server: SERVER, client: fakeClient(), collect: vi.fn(), currentUrl: async () => RAW, pollMs: 0 });
  expect(root.querySelector("button")).toBeNull();
  expect(root.textContent).toContain("TERVON can only check web pages");
});

test("starts a demo session when the server asks for one, then retries once", async () => {
  const analyzeUrl = vi
    .fn()
    .mockRejectedValueOnce(new ClientError(401, "x"))
    .mockResolvedValueOnce("id-1");
  const client = fakeClient({ analyzeUrl });
  startPopup(root, { target: { url: RAW }, server: SERVER, client, collect: vi.fn(), currentUrl: async () => RAW, pollMs: 0 });
  button("Send address").click();
  await vi.waitFor(() => expect(analyzeUrl).toHaveBeenCalledTimes(2));
  expect(client.startSession).toHaveBeenCalledTimes(1);
});

test("an error shows the client's fixed message", async () => {
  const client = fakeClient({ analyzeUrl: vi.fn().mockRejectedValue(new ClientError(400, "The check could not be sent. Please try again.")) });
  startPopup(root, { target: { url: RAW }, server: SERVER, client, collect: vi.fn(), currentUrl: async () => RAW, pollMs: 0 });
  button("Send address").click();
  await vi.waitFor(() => expect(root.querySelector("[role=alert]")?.textContent).toBe("The check could not be sent. Please try again."));
});

test("result uses the website's wording through text nodes only", async () => {
  const hostile = "<img src=x onerror=alert(1)>";
  const getResult = vi
    .fn()
    .mockResolvedValueOnce({ status: "running" })
    .mockResolvedValueOnce({
      status: "succeeded",
      verdict: "dangerous",
      verdict_summary: hostile,
      did_not_check: ["Whether the site is real", hostile],
      findings: [{ category: "Lookalike", plain: "The address imitates a brand.", evidence: hostile }],
    });
  startPopup(root, { target: { url: RAW }, server: SERVER, client: fakeClient({ getResult }), collect: vi.fn(), currentUrl: async () => RAW, pollMs: 0 });
  button("Send address").click();
  await vi.waitFor(() => expect(root.textContent).toContain("This looks dangerous"));

  expect(root.querySelector("img")).toBeNull();
  expect(root.textContent).toContain(hostile);
  expect(root.textContent).toContain("What TERVON did not check");
  expect(root.textContent).toContain("Whether the site is real");
  expect(root.textContent).not.toContain("The address imitates a brand.");
  button("Show details").click();
  expect(root.textContent).toContain("The address imitates a brand.");
  button("Hide details").click();
  expect(root.textContent).not.toContain("The address imitates a brand.");
});

test("no rule matched never says safe, and the titles are the website's", async () => {
  const getResult = vi.fn().mockResolvedValue({ status: "succeeded", verdict: "no_rule_matched", verdict_summary: null, did_not_check: [], findings: [] });
  startPopup(root, { target: { url: RAW }, server: SERVER, client: fakeClient({ getResult }), collect: vi.fn(), currentUrl: async () => RAW, pollMs: 0 });
  button("Send address").click();
  await vi.waitFor(() => expect(root.textContent).toContain("No rule matched"));
  expect(root.textContent).not.toMatch(/\bsafe\b/i);

  const dashboard = (f: string) => readFileSync(join(import.meta.dirname, "../../dashboard/src/components", f), "utf8");
  for (const title of Object.values(VERDICT_TITLES)) expect(dashboard("VerdictBanner.tsx")).toContain(`title: "${title}"`);
  for (const words of ["What TERVON did not check", "Show details", "Hide details"]) expect(dashboard("ResultsView.tsx")).toContain(words);
  expect(Object.keys(VERDICT_TITLES).sort()).toEqual(["dangerous", "no_rule_matched", "suspicious"]);
});
