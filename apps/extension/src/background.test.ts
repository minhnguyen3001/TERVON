import { afterEach, expect, test, vi } from "vitest";

type Listener = (...args: unknown[]) => unknown;

/** A chrome global where every `x.onY.addListener` is recorded and every call is a spy. */
function fakeChrome() {
  const listeners: Record<string, Listener[]> = {};
  const calls: string[] = [];
  const ns = (path: string): unknown =>
    new Proxy(() => {}, {
      get: (_t, key: string) => {
        const p = `${path}.${key}`;
        if (key === "addListener") return (fn: Listener) => (listeners[path] ??= []).push(fn);
        return ns(p);
      },
      apply: (_t, _this, args) => {
        calls.push(path);
        if (path === "chrome.windows.create") created.push(args[0]);
        return Promise.resolve();
      },
    });
  const created: unknown[] = [];
  return { chrome: ns("chrome"), listeners, calls, created };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
});

test("test_nothing_sent_before_click", async () => {
  const fake = fakeChrome();
  const fetchSpy = vi.fn();
  vi.stubGlobal("chrome", fake.chrome);
  vi.stubGlobal("fetch", fetchSpy);
  await import("./background");

  // Only menu setup on install and the context-menu click; no tab, navigation or message hooks.
  expect(Object.keys(fake.listeners).sort()).toEqual(["chrome.contextMenus.onClicked", "chrome.runtime.onInstalled"]);
  expect(fake.calls).toEqual([]);
  expect(fetchSpy).not.toHaveBeenCalled();

  fake.listeners["chrome.runtime.onInstalled"][0]();
  expect(fake.calls).toEqual(["chrome.contextMenus.create"]);

  await fake.listeners["chrome.contextMenus.onClicked"][0]({
    menuItemId: "tervon-check-link",
    linkUrl: "https://example.test/a?b=c#d",
  });
  expect(fake.created).toEqual([
    expect.objectContaining({
      type: "popup",
      url: `popup.html?link=${encodeURIComponent("https://example.test/a?b=c#d")}`,
    }),
  ]);
  // Even the click only opens the preview: nothing is sent until the user presses a button.
  expect(fetchSpy).not.toHaveBeenCalled();
});
