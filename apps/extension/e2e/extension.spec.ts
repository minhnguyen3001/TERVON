// End-to-end: the built extension (../dist) in Playwright's Chromium against a running TERVON
// stack. Every page here is SYNTHETIC: invented hosts on the reserved .test/.invalid names,
// served by a local server below through --host-resolver-rules; nothing reaches the internet.
import { chromium, expect, test, type Browser, type BrowserContext, type CDPSession, type Page, type Request } from "@playwright/test";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ORIGIN = process.env.TERVON_E2E_ORIGIN ?? "http://localhost:3000";
const ID = "djlnkfjpfogmpkploeglpnegkeffjnlf";
const DIST = join(import.meta.dirname, "..", "dist");
// Lets Playwright report the service worker's requests too, so "no request" covers it.
process.env.PW_EXPERIMENTAL_SERVICE_WORKER_NETWORK_EVENTS = "1";

const SHOP = "http://shop.example.test/item?id=42&session=Zk3qR8vT2mWx9LpB4nYc7HdJ#reviews";
const SHOP_SENT = "http://shop.example.test/item?id=42&session=[redacted]";
const LOOKALIKE = "http://examp1ebank.test/statement";
const LINK = "http://examp1ebank.test/statement?ref=mail#top";
const LINK_SENT = "http://examp1ebank.test/statement?ref=mail";

const PAGES: Record<string, string> = {
  "shop.example.test": `<!doctype html><title>TITLE-MARKER synthetic shop</title>
<!-- SYNTHETIC SAMPLE: invented for the TERVON plug-in test. Not a real site. -->
<p>TEXT-MARKER An invented shop page.</p>
<form action="/search" method="get"><input name="q" type="search"></form>
<a href="/a">a</a> <a href="/b">b</a> <a id="lookalike" href="${LINK}">statement</a>`,
  "examp1ebank.test": `<!doctype html><title>TITLE-MARKER Example Bank sign in (synthetic)</title>
<!-- SYNTHETIC SAMPLE: a look-alike of the fictional Example Bank (1 for l). Not a real site. -->
<p>TEXT-MARKER Sign in to see your statement.</p>
<form action="http://collector.example.invalid/submit" method="post">
<input name="user" type="text"><input name="pass" type="password"><button>Sign in</button></form>`,
};

let server: Server;
let ctx: BrowserContext; // Chromium with both extensions: tabs and service workers
let endpoint: string; // the same browser over CDP, for extension popups ctx does not attach to
const connections: Browser[] = [];
let cdp: CDPSession;
let otherId: string;
const dirs: string[] = [];
const log: Request[] = [];

test.beforeAll(async () => {
  const manifest = JSON.parse(await readFile(join(DIST, "manifest.json"), "utf8"));
  expect(manifest.host_permissions, "build with TERVON_ORIGIN set to the stack's origin").toEqual([`${ORIGIN}/*`]);
  server = createServer((req, res) => {
    const page = PAGES[req.headers.host ?? ""];
    res.writeHead(page ? 200 : 404, { "content-type": "text/html; charset=utf-8" }).end(page ?? "");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;

  // A second copy without the fixed key gets a different extension ID.
  const tmp = await mkdtemp(join(tmpdir(), "tervon-e2e-"));
  dirs.push(tmp);
  const other = join(tmp, "other");
  await cp(DIST, other, { recursive: true });
  delete manifest.key;
  await writeFile(join(other, "manifest.json"), JSON.stringify(manifest));

  const profile = join(tmp, "profile");
  ctx = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    headless: !process.env.HEADED,
    args: [
      `--disable-extensions-except=${DIST},${other}`,
      `--load-extension=${DIST},${other}`,
      "--enable-unsafe-extension-debugging", // allows CDP Extensions.triggerAction (the toolbar click)
      "--remote-debugging-port=0",
      `--host-resolver-rules=MAP shop.example.test 127.0.0.1:${port}, MAP examp1ebank.test 127.0.0.1:${port}`,
      "--disable-features=HttpsUpgrades",
    ],
  });
  while (ctx.serviceWorkers().length < 2) await ctx.waitForEvent("serviceworker");
  otherId = new URL(ctx.serviceWorkers().map((w) => w.url()).find((u) => !u.includes(ID))!).host;

  let devtools = "";
  while (!devtools) devtools = await readFile(join(profile, "DevToolsActivePort"), "utf8").catch(() => "");
  endpoint = `http://127.0.0.1:${devtools.split("\n")[0]}`;
  ctx.on("request", (r) => log.push(r));
  cdp = await ctx.browser()!.newBrowserCDPSession();
});

test.afterAll(async () => {
  for (const b of connections) await b.close(); // disconnects only
  await ctx?.close();
  server?.close();
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

async function visit(url: string): Promise<Page> {
  const page = await ctx.newPage();
  await page.goto(url);
  return page;
}

/** What a toolbar click does: Chrome opens popup.html and grants activeTab for this tab. */
async function clickToolbar(page: Page): Promise<Page> {
  const { targetInfos } = await cdp.send("Target.getTargets", { filter: [{ type: "tab" }] });
  const tab = targetInfos.find((t) => t.url === page.url());
  expect(tab, "tab target for the page").toBeTruthy();
  await cdp.send("Extensions.triggerAction" as never, { id: ID, targetId: tab!.targetId } as never);
  return opened(`chrome-extension://${ID}/popup.html`);
}

/** The new page whose address starts with `prefix` (a page event can fire before its URL is set). */
async function opened(prefix: string): Promise<Page> {
  const popupTarget = async () =>
    (await cdp.send("Target.getTargets")).targetInfos.some((t) => t.type === "page" && t.url.startsWith(prefix));
  await expect.poll(popupTarget).toBe(true);
  // Playwright attaches to an extension popup only when connecting finds it already open.
  const b = await chromium.connectOverCDP(endpoint);
  connections.push(b);
  const page = b.contexts()[0].pages().find((p) => p.url().startsWith(prefix))!;
  page.on("request", (r) => log.push(r));
  return page;
}

const apiCalls = (from: number) => log.slice(from).filter((r) => r.url().startsWith(`${ORIGIN}/api/v1/`));
const analysisPosts = (from: number) =>
  apiCalls(from).filter((r) => r.method() === "POST" && new URL(r.url()).pathname === "/api/v1/analyses");

async function verdictTitle(popup: Page): Promise<string> {
  const done = popup.locator(".banner h2, [role=alert]");
  await expect(done).toBeVisible({ timeout: 90_000 });
  expect(await popup.locator("[role=alert]").allTextContents(), "error shown in the popup").toEqual([]);
  return (await done.textContent()) ?? "";
}

test("extension makes no request until clicked", async () => {
  const from = log.length;
  const page = await visit(SHOP);
  await page.waitForTimeout(5000);
  const outside = () => log.slice(from).map((r) => r.url()).filter((u) => !u.startsWith("chrome-extension://"));
  expect(outside().every((u) => u.startsWith("http://shop.example.test/"))).toBe(true);
  expect(outside().filter((u) => u.startsWith(ORIGIN))).toEqual([]);

  // The click opens the preview; still nothing is sent.
  const popup = await clickToolbar(page);
  await expect(popup.getByTestId("address")).toHaveText(SHOP_SENT);
  await popup.waitForTimeout(2000);
  expect(outside().filter((u) => !u.startsWith("http://shop.example.test/"))).toEqual([]);
  await popup.close();
  await page.close();
});

test("session cookie flows from the extension popup", async () => {
  const page = await visit(SHOP);
  const popup = await clickToolbar(page);
  const from = log.length;
  await popup.getByRole("button", { name: "Send address" }).click();
  await verdictTitle(popup);

  // Redacted evidence: methods, paths, statuses, and cookie names and attributes, never values.
  const evidence = [];
  for (const r of apiCalls(from)) {
    const res = await r.response();
    const sent = (await r.allHeaders()).cookie ?? "";
    const set = res ? ((await res.allHeaders())["set-cookie"] ?? "") : "";
    evidence.push({
      call: `${r.method()} ${new URL(r.url()).pathname.replace(/[0-9a-f-]{36}$/, "<id>")}`,
      status: res?.status(),
      origin: (await r.allHeaders()).origin,
      sends_session_cookie: /(^|;\s*)tervon_session=/.test(sent),
      set_cookie: set.replace(/tervon_session=[^;]*/, "tervon_session=<value>"),
    });
  }
  console.log(JSON.stringify(evidence, null, 2));

  const calls = evidence.map((e) => `${e.call} ${e.status}`);
  expect(calls.slice(0, 4)).toEqual([
    "POST /api/v1/analyses 401",
    "GET /api/v1/demo/challenge 200",
    "POST /api/v1/demo/session 201",
    "POST /api/v1/analyses 202",
  ]);
  expect(evidence[2].set_cookie).toMatch(/tervon_session=<value>.*samesite=lax/i);
  for (const e of evidence.slice(3)) expect(e.sends_session_cookie, e.call).toBe(true);
  const cookie = (await ctx.cookies(ORIGIN)).find((c) => c.name === "tervon_session");
  expect(cookie?.sameSite).toBe("Lax");
  await popup.close();
  await page.close();
});

test("address only sends sanitised url and no features", async () => {
  const page = await visit(SHOP);
  const popup = await clickToolbar(page);
  await expect(popup.getByTestId("address")).toHaveText(SHOP_SENT);
  await expect(popup.getByTestId("server")).toHaveText(ORIGIN);
  const from = log.length;
  await popup.getByRole("button", { name: "Send address" }).click();
  await verdictTitle(popup);
  const [post] = analysisPosts(from);
  expect(post.postDataJSON()).toEqual({ url: SHOP_SENT });
  await popup.close();
  await page.close();
});

test("extra button sends features without title or text", async () => {
  const page = await visit(SHOP);
  const popup = await clickToolbar(page);
  await popup.getByRole("button", { name: "Also send the page's form and link structure" }).click();
  const shown = JSON.parse((await popup.getByTestId("payload").textContent()) ?? "");
  const from = log.length;
  await popup.getByRole("button", { name: "Send address and structure" }).click();
  await verdictTitle(popup);
  const [post] = analysisPosts(from);
  const body = post.postDataJSON();
  expect(body).toEqual(shown); // exactly what the preview showed
  expect(Object.keys(body)).toEqual(["url", "page_features"]);
  expect(body.url).toBe(SHOP_SENT);
  const features = JSON.stringify(body.page_features);
  for (const banned of ["MARKER", "://", "example", "/search", '"title"', '"text"']) expect(features).not.toContain(banned);
  expect(body.page_features.forms).toHaveLength(1);
  await popup.close();
  await page.close();
});

test("lookalike sample page gets dangerous banner through real stack", async () => {
  const page = await visit(LOOKALIKE);
  const popup = await clickToolbar(page);
  await popup.getByRole("button", { name: "Also send the page's form and link structure" }).click();
  const from = log.length;
  await popup.getByRole("button", { name: "Send address and structure" }).click();
  expect(await verdictTitle(popup)).toBe("This looks dangerous");
  await expect(popup.getByRole("heading", { name: "What TERVON did not check" })).toBeVisible();
  const [form] = analysisPosts(from)[0].postDataJSON().page_features.forms;
  expect(form).toMatchObject({ has_password_field: true, action_same_registered_domain: false, action_scheme: "http" });
  await popup.close();
  await page.close();
});

test("context menu checks link address", async () => {
  const page = await visit(SHOP);
  const href = await page.locator("#lookalike").evaluate((a) => (a as HTMLAnchorElement).href);
  const worker = ctx.serviceWorkers().find((w) => w.url().includes(ID))!;
  // The native menu cannot be clicked from Playwright: check the item exists, then fire the
  // real onClicked listener with what Chrome passes for a link.
  expect(await worker.evaluate(() => chrome.contextMenus.update("tervon-check-link", {}).then(() => "ok"))).toBe("ok");
  await worker.evaluate(
    ([linkUrl, pageUrl]) => {
      // dispatch exists on extension events at runtime but not in @types/chrome.
      const ev = chrome.contextMenus.onClicked as unknown as { dispatch: (info: object) => void };
      ev.dispatch({ menuItemId: "tervon-check-link", linkUrl, pageUrl, editable: false });
    },
    [href, page.url()],
  );
  const popup = await opened(`chrome-extension://${ID}/popup.html?link=`);
  await expect(popup.getByTestId("address")).toHaveText(LINK_SENT);
  await expect(popup.getByRole("button", { name: "Also send the page's form and link structure" })).toHaveCount(0);
  const from = log.length;
  await popup.getByRole("button", { name: "Send address" }).click();
  expect(await verdictTitle(popup)).toBe("This looks dangerous");
  expect(analysisPosts(from)[0].postDataJSON()).toEqual({ url: LINK_SENT });
  await popup.close();
  await page.close();
});

test("origin check still blocks other extension ids", async () => {
  const post = (page: Page) =>
    page.evaluate(async (origin) => {
      const res = await fetch(`${origin}/api/v1/analyses`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      return { status: res.status, body: await res.text() };
    }, ORIGIN);
  const from = log.length;
  const theirs = await visit(`chrome-extension://${otherId}/popup.html`);
  const ours = await visit(`chrome-extension://${ID}/popup.html`);
  const refused = await post(theirs);
  const accepted = await post(ours);
  const sent = await Promise.all(
    analysisPosts(from).map(async (r) => {
      const h = await r.allHeaders();
      return { origin: h.origin, sends_session_cookie: /(^|;\s*)tervon_session=/.test(h.cookie ?? "") };
    }),
  );
  console.log(JSON.stringify({ otherId, refused, accepted: accepted.status, sent }));
  expect(sent.map((s) => s.origin)).toEqual([`chrome-extension://${otherId}`, `chrome-extension://${ID}`]);
  expect(refused).toEqual({ status: 403, body: '{"detail":"Cross-site request refused"}' });
  // Past the origin check: refused for the empty body (400), or 401 if this browser has no session yet.
  expect([400, 401]).toContain(accepted.status);
  await theirs.close();
  await ours.close();
});
