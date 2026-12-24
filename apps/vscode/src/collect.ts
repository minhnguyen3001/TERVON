import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { crc32, deflateRawSync } from "node:zlib";

export interface WorkspaceFile {
  /** Relative to the workspace root, "/"-separated. */
  path: string;
  size: number;
  /** Read once: the bytes previewed are the bytes sent. */
  data: Uint8Array;
}

export interface Limits {
  maxFileBytes: number;
  maxTotalBytes: number;
  maxFiles: number;
}

// The server takes at most 1,000 archive members; 8 MB stays under its 10 MB upload limit.
export const LIMITS: Limits = { maxFileBytes: 1_000_000, maxTotalBytes: 8_000_000, maxFiles: 1000 };
const NEVER = new Set([".git", "node_modules"]);
const BINARY_SNIFF = 8000; // git's own rule: a NUL byte in the first 8,000 bytes

interface Rule {
  regex: RegExp;
  negate: boolean;
  dirOnly: boolean;
  /** Folder of the .gitignore, "" for the root, else ending in "/". */
  base: string;
}

function globToRegex(glob: string): string {
  let out = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*" && glob[i + 1] === "*" && (i === 0 || glob[i - 1] === "/") && (glob[i + 2] === "/" || i + 2 === glob.length)) {
      out += i + 2 === glob.length ? ".*" : "(?:.*/)?";
      i += 2; // also eats the "/" after "**"
    } else if (c === "*") out += "[^/]*";
    else if (c === "?") out += "[^/]";
    else if (c === "\\" && i + 1 < glob.length) out += "\\" + glob[++i];
    else if (c === "[") {
      const end = glob.indexOf("]", i + 2);
      if (end === -1) out += "\\[";
      else {
        const body = glob.slice(i + 1, end).replace(/\\/g, "\\\\");
        out += "[" + (body[0] === "!" ? "^" + body.slice(1) : body) + "]";
        i = end;
      }
    } else out += c.replace(/[.+^${}()|\]\\/]/g, "\\$&");
  }
  return out;
}

/** The common .gitignore subset (see README): comments, blank lines, `!`, trailing `/`,
 * anchoring by a leading or inner `/`, `*`, `?`, `**`, `[...]` and `\` escapes. */
export function parseGitignore(text: string, base: string): Rule[] {
  const rules: Rule[] = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/(?<!\\)\s+$/, "");
    if (!line || line.startsWith("#")) continue;
    const negate = line.startsWith("!");
    if (negate) line = line.slice(1);
    const dirOnly = line.endsWith("/");
    if (dirOnly) line = line.slice(0, -1);
    if (!line) continue;
    const anchored = line.includes("/");
    if (line.startsWith("/")) line = line.slice(1);
    const body = globToRegex(line);
    rules.push({ regex: new RegExp(anchored ? `^${body}$` : `(?:^|/)${body}$`), negate, dirOnly, base });
  }
  return rules;
}

function ignored(rules: Rule[], rel: string, isDir: boolean): boolean {
  let out = false;
  for (const r of rules) {
    if (r.dirOnly && !isDir) continue;
    if (!rel.startsWith(r.base)) continue;
    if (r.regex.test(rel.slice(r.base.length))) out = !r.negate; // last match wins
  }
  return out;
}

/** Every file that would be sent, sorted by path. Skips `.git`, `node_modules`, links,
 * ignored, binary, unreadable and over-size files, and files past the total or count limit;
 * ignored folders are not walked, so their files are not counted in `skipped` (an unreadable
 * folder counts as one). */
export function collectFiles(root: string, limits: Limits = LIMITS): { files: WorkspaceFile[]; skipped: number } {
  const files: WorkspaceFile[] = [];
  let skipped = 0;
  let total = 0;

  const walk = (dir: string, rel: string, inherited: Rule[]): void => {
    let rules = inherited;
    try {
      rules = [...inherited, ...parseGitignore(readFileSync(join(dir, ".gitignore"), "utf8"), rel)];
    } catch {
      // no .gitignore here
    }
    const names = readdirSync(dir).sort();
    for (const name of names) {
      const path = rel + name;
      const full = join(dir, name);
      // One unreadable entry (say a root-owned file in a Docker volume) is skipped and counted,
      // never the whole check stopped.
      let data: Uint8Array;
      try {
        const st = lstatSync(full);
        if (st.isDirectory()) {
          if (!NEVER.has(name) && !ignored(rules, path, true)) walk(full, path + "/", rules);
          continue;
        }
        if (!st.isFile() || ignored(rules, path, false)) {
          skipped++; // links and special files are never followed
          continue;
        }
        if (st.size > limits.maxFileBytes || total + st.size > limits.maxTotalBytes || files.length >= limits.maxFiles) {
          skipped++;
          continue;
        }
        data = new Uint8Array(readFileSync(full));
        if (data.length !== st.size || data.subarray(0, BINARY_SNIFF).includes(0)) {
          skipped++;
          continue;
        }
      } catch {
        skipped++;
        continue;
      }
      total += data.length;
      files.push({ path, size: data.length, data });
    }
  };
  walk(root, "", []);
  // Sorted walk per folder is not a global path sort ("a/b" vs "a.txt"): sort once at the end.
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return { files, skipped };
}

/** A plain zip (deflate, UTF-8 names, no Unix modes, fixed 1980 timestamps). */
export function buildZip(files: WorkspaceFile[]): Uint8Array {
  const local: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  const DOS_DATE = (0 << 9) | (1 << 5) | 1; // 1980-01-01
  for (const f of files) {
    const name = Buffer.from(f.path, "utf8");
    const packed = deflateRawSync(f.data);
    const crc = crc32(f.data);
    const head = Buffer.alloc(30);
    head.writeUInt32LE(0x04034b50, 0);
    head.writeUInt16LE(20, 4); // version needed
    head.writeUInt16LE(0x0800, 6); // names are UTF-8
    head.writeUInt16LE(8, 8); // deflate
    head.writeUInt16LE(0, 10);
    head.writeUInt16LE(DOS_DATE, 12);
    head.writeUInt32LE(crc, 14);
    head.writeUInt32LE(packed.length, 18);
    head.writeUInt32LE(f.data.length, 22);
    head.writeUInt16LE(name.length, 26);
    head.writeUInt16LE(0, 28);
    const dir = Buffer.alloc(46);
    dir.writeUInt32LE(0x02014b50, 0);
    dir.writeUInt16LE(20, 4); // made by: MS-DOS, so external attributes carry no Unix mode
    head.copy(dir, 6, 4, 30); // version needed .. name length: same fields as the local header
    // comment length, disk number, internal and external attributes stay 0
    dir.writeUInt32LE(offset, 42);
    central.push(dir, name);
    local.push(head, name, packed);
    offset += head.length + name.length + packed.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...local, cd, end]));
}
