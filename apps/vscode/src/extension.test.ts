import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import * as vscode from "./test/vscode";
import { activate, NOT_A_REPOSITORY } from "./extension";
import { collectFiles } from "./collect";
import { strippedTop, toDiagnostics } from "./diagnostics";

vi.mock("../../dashboard/src/lib/pow", () => ({ solvePowChunked: vi.fn(async () => "nonce") }));

const root = join(import.meta.dirname, "..");
let ws: string;

function put(rel: string, content: string | Uint8Array): void {
  mkdirSync(dirname(join(ws, rel)), { recursive: true });
  writeFileSync(join(ws, rel), content);
}

function reply(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

/** Names inside a zip, read by Python's zipfile (the backend's reader), never by our own code. */
function zipNames(bytes: Uint8Array): string[] {
  const out = execFileSync("python3", ["-I", "-c", "import sys,zipfile,io,json;z=zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read()));z.testzip();print(json.dumps(z.namelist()))"], { input: bytes });
  return JSON.parse(out.toString());
}

const SECRET_LINE = "password = 'hunter2-very-private'";
const RESULT = {
  id: "a1",
  status: "succeeded",
  input_type: "repository",
  verdict: "findings",
  findings_truncated: false,
  findings: [
    { severity: "HIGH", rule_id: "py.eval_exec", plain: "Code runs text that can change.", evidence: SECRET_LINE, file_path: "app/main.py", line_start: 3, line_end: 3 },
    { severity: "INFO", rule_id: "code.inventory", plain: null, evidence: "app/main.py python", file_path: null, line_start: null, line_end: null },
  ],
};

/** A fetch stub playing the server: challenge, session (sets the cookie), upload, result. */
function server(origin = "http://localhost:3000") {
  return vi.fn(async (url: string, init: RequestInit = {}) => {
    const path = new URL(url).pathname;
    if (path === "/api/v1/demo/challenge") return reply(200, { token: "tok", difficulty_bits: 8 });
    if (path === "/api/v1/demo/session")
      return reply(201, {}, { "Set-Cookie": "tervon_session=s3cr3t; HttpOnly; Path=/; SameSite=lax" });
    if (path === "/api/v1/analyses" && init.method === "POST") return reply(202, { id: "a1" });
    if (path === "/api/v1/analyses/a1") return reply(200, RESULT);
    throw new Error(`unexpected ${origin} ${path}`);
  });
}

async function runCommand(): Promise<void> {
  const ctx = { subscriptions: [] as unknown[] };
  activate(ctx as never);
  await vscode.commandsRegistered.get("tervon.checkWorkspace")!();
}

beforeEach(() => {
  vscode.reset();
  ws = mkdtempSync(join(tmpdir(), "tervon-ws-"));
  put("package.json", "{}\n");
  put("app/main.py", `import os\n${SECRET_LINE}\neval(input())\n`);
  vscode.workspace.workspaceFolders = [{ uri: vscode.Uri.file(ws), name: "ws" }];
});

afterEach(() => {
  rmSync(ws, { recursive: true, force: true });
  vi.unstubAllGlobals();
});

test("test_nothing_sent_until_command_runs", () => {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  expect(manifest.activationEvents).toEqual(["onCommand:tervon.checkWorkspace"]);
  expect(manifest.contributes.commands.map((c: { command: string }) => c.command)).toEqual(["tervon.checkWorkspace"]);
  expect(Object.keys(manifest.contributes)).toEqual(["commands", "configuration"]);
  expect(manifest.main).toBe("./dist/extension.cjs");

  const fetchSpy = vi.fn();
  vi.stubGlobal("fetch", fetchSpy);
  activate({ subscriptions: [] } as never);
  expect([...vscode.commandsRegistered.keys()]).toEqual(["tervon.checkWorkspace"]);
  expect(fetchSpy).not.toHaveBeenCalled();
  expect(vscode.window.showWarningMessage).not.toHaveBeenCalled();
});

test("test_preview_lists_exact_files_and_server_before_send", async () => {
  const fetchSpy = server();
  vi.stubGlobal("fetch", fetchSpy);

  // Declined: nothing at all leaves the machine.
  await runCommand();
  expect(fetchSpy).not.toHaveBeenCalled();
  const [message, options, ...buttons] = vscode.window.showWarningMessage.mock.calls[0] as [string, { modal: boolean; detail: string }, ...string[]];
  expect(options.modal).toBe(true);
  expect(message).toContain("2 files");
  expect(message).toContain("B");
  expect(message).toContain("http://localhost:3000");
  expect(message).toContain("Do not send private code");
  expect(buttons).toContain("Send");
  const listed = options.detail.split("\n").filter((l) => l.startsWith("  ")).map((l) => l.trim());
  expect(listed).toEqual(["app/main.py", "package.json"]);
  const size = collectFiles(ws).files.reduce((n, f) => n + f.size, 0);
  expect(message).toContain(`(${size} B)`);

  // Confirmed: the zip holds exactly the files that were listed.
  vscode.window.showWarningMessage.mockResolvedValueOnce("Send");
  await runCommand();
  const upload = fetchSpy.mock.calls.find(([, init]) => init?.method === "POST" && init.body instanceof FormData)!;
  const file = (upload[1]!.body as FormData).get("file") as File;
  expect(file.name).toBe("workspace.zip");
  expect(zipNames(new Uint8Array(await file.arrayBuffer()))).toEqual(listed);
});

test("test_preview_can_open_the_full_list_before_asking_again", async () => {
  vi.stubGlobal("fetch", vi.fn());
  vscode.window.showWarningMessage.mockResolvedValueOnce("Show file list");
  await runCommand();
  expect(vscode.workspace.openTextDocument).toHaveBeenCalledWith({ content: "app/main.py\npackage.json\n", language: "plaintext" });
  expect(vscode.window.showWarningMessage).toHaveBeenCalledTimes(2);
  expect(fetch).not.toHaveBeenCalled();
});

test("test_ignored_and_binary_files_excluded", () => {
  put(".gitignore", "# comment\n\n*.log\n/build/\nsecret*\n!secret.example\ndocs/**/draft.md\nsub/?.tmp\n");
  put("debug.log", "x");
  put("deep/x/trace.log", "x");
  put("build/out.js", "x");
  put("src/build/keep.js", "x"); // "/build/" is anchored to the root
  put("secret.txt", "x");
  put("secret.example", "x");
  put("docs/a/b/draft.md", "x");
  put("docs/draft.md", "x"); // "**/" also matches no folder at all
  put("sub/a.tmp", "x");
  put("sub/ab.tmp", "x");
  put("nested/.gitignore", "*.txt\n!keep.txt\n");
  put("nested/drop.txt", "x");
  put("nested/keep.txt", "x");
  put("other/drop.txt", "x"); // nested rules apply only below their folder
  put(".git/config", "x");
  put("node_modules/pkg/index.js", "x");
  put("lib/node_modules/pkg/index.js", "x");
  put("image.png", new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0, 0, 0, 13]));
  put("big.txt", "a".repeat(1_000_001));

  const { files, skipped } = collectFiles(ws);
  expect(files.map((f) => f.path)).toEqual([
    ".gitignore",
    "app/main.py",
    "nested/.gitignore",
    "nested/keep.txt",
    "other/drop.txt",
    "package.json",
    "secret.example",
    "src/build/keep.js",
    "sub/ab.tmp",
  ]);
  expect(skipped).toBe(9); // 7 ignored files + the binary + the big file; ignored folders are not walked
  for (const f of files) expect(f.size).toBe(f.data.length);

  // Total and count caps: files past them are skipped, never cut.
  const capped = collectFiles(ws, { maxFileBytes: 1_000_000, maxTotalBytes: 40, maxFiles: 1000 });
  expect(capped.files.reduce((n, f) => n + f.size, 0)).toBeLessThanOrEqual(40);
  expect(collectFiles(ws, { maxFileBytes: 1_000_000, maxTotalBytes: 8_000_000, maxFiles: 3 }).files).toHaveLength(3);
});

test("test_diagnostics_mapping", () => {
  const rootUri = vscode.Uri.file("/w");
  const f = (severity: string, extra: object = {}) => ({ severity, rule_id: `r.${severity}`, plain: `Plain ${severity}.`, evidence: "EVIDENCE", file_path: "a.py", line_start: 5, line_end: 7, ...extra });
  const map = toDiagnostics(
    [
      f("CRITICAL"),
      f("HIGH"),
      f("MEDIUM"),
      f("LOW"),
      f("INFO", { line_end: null }),
      f("HIGH", { plain: null }),
      f("HIGH", { file_path: "../outside.py" }), // not a file that was sent: never placed
      f("HIGH", { file_path: null }),
    ],
    rootUri as never,
    new Set(["a.py"]),
  );
  expect(map.size).toBe(1);
  const [[uri, diags]] = [...map];
  expect(uri.fsPath).toBe("/w/a.py");
  const S = vscode.DiagnosticSeverity;
  expect(diags.map((d) => d.severity)).toEqual([S.Error, S.Error, S.Warning, S.Information, S.Information, S.Error]);
  expect(diags.map((d) => d.code)).toEqual(["r.CRITICAL", "r.HIGH", "r.MEDIUM", "r.LOW", "r.INFO", "r.HIGH"]);
  expect(diags[0].message).toBe("Plain CRITICAL.");
  expect(diags[5].message).toBe("A TERVON rule matched here.");
  expect(diags.every((d) => d.source === "TERVON" && !d.message.includes("EVIDENCE"))).toBe(true);
  expect(diags[0].range).toMatchObject({ startLine: 4, startCharacter: 0, endLine: 6 });
  expect(diags[4].range).toMatchObject({ startLine: 4, endLine: 4 });
});

test("test_server_url_setting_is_only_origin_contacted", async () => {
  vscode.setSetting("tervon.serverUrl", "https://tervon.example:8443/");
  const fetchSpy = server();
  vi.stubGlobal("fetch", fetchSpy);
  vscode.window.showWarningMessage.mockResolvedValue("Send");
  await runCommand();

  const calls = fetchSpy.mock.calls as unknown as [string, RequestInit][];
  expect(calls.map(([u]) => new URL(u).pathname)).toEqual([
    "/api/v1/demo/challenge",
    "/api/v1/demo/session",
    "/api/v1/analyses",
    "/api/v1/analyses/a1",
  ]);
  for (const [u, init] of calls) {
    expect(new URL(u).origin).toBe("https://tervon.example:8443");
    expect(init.redirect).toBe("error"); // a redirect can never take the upload elsewhere
  }
  // The session cookie goes back to the same server, from memory, only after it was set.
  expect(new Headers(calls[0][1].headers).get("cookie")).toBeNull();
  for (const [, init] of calls.slice(2)) expect(new Headers(init.headers).get("cookie")).toBe("tervon_session=s3cr3t");
  expect(vscode.window.showWarningMessage.mock.calls[0][0]).toContain("https://tervon.example:8443");
  expect(vscode.diagnostics.size).toBe(1);

  // A setting that is not a bare http(s) origin sends nothing.
  for (const bad of ["file:///etc", "https://tervon.example/path", "not a url", "https://user:pw@tervon.example"]) {
    vscode.reset();
    vscode.workspace.workspaceFolders = [{ uri: vscode.Uri.file(ws), name: "ws" }];
    vscode.setSetting("tervon.serverUrl", bad);
    fetchSpy.mockClear();
    await runCommand();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(vscode.window.showWarningMessage).not.toHaveBeenCalled();
    expect(vscode.window.showErrorMessage).toHaveBeenCalledWith("TERVON: the server setting (tervon.serverUrl) must be a bare http or https address such as http://localhost:3000.");
  }
});

test("test_no_content_logged_to_output_channel", async () => {
  vi.stubGlobal("fetch", server());
  vscode.window.showWarningMessage.mockResolvedValue("Send");
  const logs = vi.spyOn(console, "log");
  await runCommand();

  const text = vscode.output.join("\n");
  expect(text).toContain("2 files");
  expect(text).toContain("1 finding in the Problems panel");
  expect(text).toContain("1 without a file: INFO 1");
  for (const banned of [SECRET_LINE, "hunter2", "eval(input())", "app/main.py", "main.py", ws, "s3cr3t", "Code runs text", "python"]) {
    expect(text).not.toContain(banned);
  }
  expect(logs).not.toHaveBeenCalled();
  // Every user-facing message too: fixed words and counts only.
  const shown = [vscode.window.showInformationMessage, vscode.window.showErrorMessage].flatMap((m) => m.mock.calls.flat()).join("\n");
  expect(shown).not.toContain("hunter2");
  expect(shown).not.toContain("app/main.py");
});

test("test_non_repository_answer_warns_in_the_notification_not_no_rule_matched", async () => {
  const fileTyped = { ...RESULT, input_type: "file", verdict: "no_rule_matched", findings: [] };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) =>
      new URL(url).pathname === "/api/v1/analyses/a1" ? reply(200, fileTyped) : server()(url, init),
    ),
  );
  vscode.window.showWarningMessage.mockResolvedValueOnce("Send");
  await runCommand();
  expect(vscode.window.showInformationMessage).not.toHaveBeenCalled();
  const last = vscode.window.showWarningMessage.mock.calls.at(-1)!;
  expect(last).toEqual([NOT_A_REPOSITORY]);
  expect(String(last[0])).not.toContain("No rule matched");
});

test("test_one_top_folder_workspace_still_gets_diagnostics", async () => {
  // The server strips a lone top folder (GitHub zip layout): "src/app.py" comes back as "app.py".
  const sent = new Set(["src/app.py", "src/lib/b.py"]);
  expect(strippedTop(sent)).toBe("src");
  expect(strippedTop(new Set(["src/app.py", "README.md"]))).toBeNull();
  expect(strippedTop(new Set(["src", "src/a.py"]))).toBeNull(); // the server keeps these too
  expect(strippedTop(new Set())).toBeNull();
  const f = (file_path: string) => ({ severity: "HIGH", rule_id: "r", plain: "p", file_path, line_start: 1, line_end: 1 });
  const map = toDiagnostics([f("app.py"), f("lib/b.py"), f("src/app.py")], vscode.Uri.file("/w") as never, sent);
  expect([...map.keys()].map((u) => u.fsPath).sort()).toEqual(["/w/src/app.py", "/w/src/lib/b.py"]);

  // Whole command: a workspace holding only app/ gets its finding in the Problems panel.
  rmSync(join(ws, "package.json"));
  const stripped = { ...RESULT, findings: RESULT.findings.map((x) => (x.file_path ? { ...x, file_path: "main.py" } : x)) };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) =>
      new URL(url).pathname === "/api/v1/analyses/a1" ? reply(200, stripped) : server()(url, init),
    ),
  );
  vscode.window.showWarningMessage.mockResolvedValueOnce("Send");
  await runCommand();
  expect(vscode.diagnostics.size).toBe(1);
  expect(vscode.window.showInformationMessage).toHaveBeenCalledWith("TERVON: Serious findings. 1 finding in the Problems panel.");
});

test("test_nothing_analysed_toast_never_says_no_rule_matched", async () => {
  const nothing = { ...RESULT, verdict: "nothing_analysed", findings: [RESULT.findings[1]] };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) =>
      new URL(url).pathname === "/api/v1/analyses/a1" ? reply(200, nothing) : server()(url, init),
    ),
  );
  vscode.window.showWarningMessage.mockResolvedValueOnce("Send");
  await runCommand();
  expect(vscode.window.showInformationMessage).toHaveBeenCalledWith("TERVON: Nothing was analysed. 0 findings in the Problems panel.");
});

test.skipIf(process.getuid?.() === 0)("test_unreadable_file_is_skipped_and_counted", () => {
  put("locked.py", "x = 1\n");
  chmodSync(join(ws, "locked.py"), 0o000);
  try {
    const { files, skipped } = collectFiles(ws);
    expect(files.map((f) => f.path)).toEqual(["app/main.py", "package.json"]);
    expect(skipped).toBe(1);
  } finally {
    chmodSync(join(ws, "locked.py"), 0o600);
  }
});
