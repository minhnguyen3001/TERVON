import { execFileSync } from "node:child_process";
import { expect, test } from "vitest";
import { buildZip } from "./collect";

test("buildZip writes a deflated zip that Python's zipfile (the backend's reader) accepts", () => {
  const enc = new TextEncoder();
  const files = [
    { path: "a.txt", size: 5, data: enc.encode("hello") },
    { path: "dir/ü.py", size: 0, data: new Uint8Array() },
    { path: "big.txt", size: 30000, data: enc.encode("x".repeat(30000)) },
  ];
  const zip = buildZip(files);
  expect(zip.length).toBeLessThan(2000); // really compressed
  const script =
    "import sys,zipfile,io,json,stat;z=zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read()));assert z.testzip() is None;" +
    "print(json.dumps([[i.filename,z.read(i).decode(),i.compress_type,stat.S_IFMT(i.external_attr>>16)] for i in z.infolist()]))";
  const out = JSON.parse(execFileSync("python3", ["-I", "-c", script], { input: zip }).toString());
  expect(out).toEqual([
    ["a.txt", "hello", 8, 0],
    ["dir/ü.py", "", 8, 0],
    ["big.txt", "x".repeat(30000), 8, 0],
  ]);
});
