// Runs inside the real VS Code extension host (loaded by run.mjs). It sits inside the extension's
// folder, so `require("vscode")` returns the same API object the extension uses: the dialogs below
// are replaced here, in the test only, because a headless host cannot click a modal. The
// extension itself has no test switch.
const vscode = require("vscode");
const assert = require("node:assert/strict");
const http = require("node:http");
const { statSync } = require("node:fs");
const zlib = require("node:zlib");

const UPSTREAM = new URL(process.env.TERVON_E2E_ORIGIN || "http://localhost:3000");
const SECRET = "AKIAIOSFODNN7EXAMPLE"; // the fake AWS documentation key in config.py
const SECRET_CORE = "IOSFODNN7EXAMPLE";

// Request log: a counting proxy in front of the stack. tervon.serverUrl points here, and the
// extension contacts only that origin, so every request it makes is in this list.
const requests = [];
function startProxy() {
  const server = http.createServer((req, res) => {
    requests.push({
      method: req.method,
      path: req.url.split("?")[0],
      origin: req.headers.origin ?? null,
      secFetchSite: req.headers["sec-fetch-site"] ?? null,
      secFetchMode: req.headers["sec-fetch-mode"] ?? null,
    });
    const up = http.request(
      { hostname: UPSTREAM.hostname, port: UPSTREAM.port || 80, method: req.method, path: req.url, headers: { ...req.headers, host: UPSTREAM.host } },
      (r) => {
        res.writeHead(r.statusCode ?? 502, r.headers);
        r.pipe(res);
      },
    );
    up.on("error", () => res.writeHead(502).end());
    req.pipe(up);
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

// Replaced dialogs: every call is recorded; the modal preview answers `answer`.
const calls = [];
let answer;
for (const kind of ["showWarningMessage", "showInformationMessage", "showErrorMessage"]) {
  vscode.window[kind] = async (...args) => {
    calls.push({ kind, args });
    return args[1] && args[1].modal ? answer : undefined;
  };
}

function tervonDiagnostics() {
  return vscode.languages.getDiagnostics().flatMap(([uri, list]) => list.filter((d) => d.source === "TERVON").map((d) => ({ uri, d })));
}

function withTimeout(promise, ms, what) {
  let timer;
  const timeout = new Promise((_, reject) => (timer = setTimeout(() => reject(new Error(`${what}: no result in ${ms / 1000} s`)), ms)));
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function run() {
  const server = await startProxy();
  const origin = `http://127.0.0.1:${server.address().port}`;
  const root = vscode.workspace.workspaceFolders[0].uri;
  const file = (name) => vscode.Uri.joinPath(root, name);
  const total = ["config.py", "jobs.py"].reduce((n, f) => n + statSync(file(f).fsPath).size, 0);
  assert.ok(total < 1000);
  await vscode.workspace.getConfiguration("tervon").update("serverUrl", origin, vscode.ConfigurationTarget.Global);
  const ext = vscode.extensions.getExtension("tervon.tervon-vscode");
  assert.ok(ext, "the extension under test is loaded");

  const tests = {
    async test_cancel_at_preview_sends_nothing() {
      assert.equal(ext.isActive, false, "not active before the command runs");
      answer = undefined; // the user closes the dialog
      await withTimeout(vscode.commands.executeCommand("tervon.checkWorkspace"), 60_000, "command");
      assert.equal(ext.isActive, true, "activated by the command");
      assert.deepEqual(calls, [
        {
          kind: "showWarningMessage",
          args: [
            `Send 2 files (${total} B) to ${origin} for a TERVON check? Do not send private code.`,
            { modal: true, detail: "Files to send:\n  config.py\n  jobs.py" },
            "Send",
            "Show file list",
          ],
        },
      ]);
      assert.deepEqual(requests, [], "server request log empty");
      assert.deepEqual(tervonDiagnostics(), []);
    },

    async test_command_uploads_workspace_and_shows_diagnostics() {
      calls.length = 0;
      answer = "Send";
      await withTimeout(vscode.commands.executeCommand("tervon.checkWorkspace"), 300_000, "command");
      assert.equal(calls[0].kind, "showWarningMessage");
      assert.equal(calls[0].args[0], `Send 2 files (${total} B) to ${origin} for a TERVON check? Do not send private code.`);
      const last = calls[calls.length - 1];
      assert.equal(last.kind, "showInformationMessage", JSON.stringify(calls.map((c) => [c.kind, c.args[0]])));
      assert.match(last.args[0], /^TERVON: .+\. 2 findings in the Problems panel\.$/);
      assert.ok(requests.some((r) => r.method === "POST"), "the upload went through the logged origin");

      const expected = [
        ["jobs.py", "py.eval_exec", 4, "return eval(expression)"],
        ["config.py", "secret.aws_access_key", 1, "CLOUD_ACCESS_KEY"],
      ];
      const found = tervonDiagnostics();
      assert.equal(found.length, expected.length, JSON.stringify(found.map(({ uri, d }) => [uri.path, d.code])));
      for (const [name, rule, line, text] of expected) {
        const hit = found.find(({ uri, d }) => uri.toString() === file(name).toString() && d.code === rule);
        assert.ok(hit, `${rule} on ${name}`);
        assert.equal(hit.d.range.start.line, line);
        assert.equal(hit.d.range.end.line, line);
        assert.equal(hit.d.severity, vscode.DiagnosticSeverity.Error);
        assert.ok(hit.d.message.length > 0);
        const doc = await vscode.workspace.openTextDocument(file(name));
        assert.ok(doc.lineAt(line).text.includes(text), `${name}:${line + 1} is the matched line`);
      }
    },

    async test_secret_masked_in_diagnostics() {
      const found = tervonDiagnostics();
      assert.ok(found.some(({ d }) => d.code === "secret.aws_access_key"), "the secret was found");
      for (const { d } of found) {
        const shown = JSON.stringify({ message: d.message, code: d.code, source: d.source, related: d.relatedInformation ?? null, tags: d.tags ?? null });
        assert.ok(!shown.includes(SECRET) && !shown.includes(SECRET_CORE), `secret shown in ${d.code}`);
      }
      for (const c of calls) assert.ok(!JSON.stringify(c.args).includes(SECRET_CORE), "secret in a notification");
    },
  };

  const failures = [];
  for (const [name, test] of Object.entries(tests)) {
    try {
      await test();
      console.log(`  ok   ${name}`);
    } catch (e) {
      failures.push(name);
      console.log(`  FAIL ${name}: ${e instanceof Error ? e.message : e}`);
    }
  }
  // Observations for the report: the real host's Node, and what the extension's fetch sent.
  console.log(`  host: VS Code ${vscode.version}, Node ${process.versions.node}, zlib.crc32 ${typeof zlib.crc32}`);
  const seen = (k) => [...new Set(requests.map((r) => r[k]))].join(",");
  console.log(`  requests: ${requests.map((r) => `${r.method} ${r.path}`).join(" | ")}`);
  console.log(`  headers seen: origin=${seen("origin")} sec-fetch-site=${seen("secFetchSite")} sec-fetch-mode=${seen("secFetchMode")}`);
  server.close();
  if (failures.length) throw new Error(`${failures.length} e2e test(s) failed: ${failures.join(", ")}`);
}

module.exports = { run };
