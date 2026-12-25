import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ENGINES_COMING, ENGINES_TODAY } from "@/lib/engines";
import AboutPage from "./page";

afterEach(cleanup);

describe("About page", () => {
  it("test_about_page_lists_exact_engines_that_exist", () => {
    render(<AboutPage />);
    const today = screen.getByRole("list", { name: "What exists today" });
    expect(within(today).getAllByRole("listitem").map((li) => li.textContent)).toEqual(
      ENGINES_TODAY.map((e) => e.text),
    );
    const coming = screen.getByRole("list", { name: "What is coming" });
    expect(within(coming).getAllByRole("listitem").map((li) => li.textContent)).toEqual([...ENGINES_COMING]);
    // The constant matches the engines the backend really registers, and nothing coming is listed as existing.
    const engines = (file: string) => readFileSync(resolve(process.cwd(), "../../backend/tervon/engines", file), "utf8");
    const registry = engines("__init__.py");
    const registered = [...registry.matchAll(/(\w+)Engine\(\)/g)].length;
    expect(ENGINES_TODAY.length).toBe(registered);
    for (const { name } of ENGINES_TODAY) {
      expect(engines(name === "phishing" || name === "codebase" ? `${name}/__init__.py` : `${name}.py`)).toContain(`name = "${name}"`);
    }
    expect(within(today).queryByText(/network|correlation/i)).toBeNull();
    // Dependency manifests are an inventory only, never a vulnerability check.
    const codebase = ENGINES_TODAY.find((e) => e.name === "codebase")!.text;
    expect(codebase).toContain("requirements.txt, package.json, go.mod and pom.xml files as an inventory");
    expect(codebase).not.toMatch(/vulnerab/i);
    // A repository with nothing analysed never gets the plain "no rule matched" wording.
    expect(codebase).toContain("the result says nothing was analysed, not that no rule matched");
    // The clear-text address checks on string literals (net.* rules).
    expect(codebase).toContain("checks for clear-text addresses: ftp:// and telnet:// addresses to hosts that are not local are findings");
    expect(codebase).toContain("plain http:// addresses and private IP addresses (10.x, 172.16-31.x, 192.168.x) are listed as information only");
    // The cross-language listen, cross-origin, TLS, cipher, cookie and token rules (Phase 4a).
    expect(codebase).toContain("runs 18 code security rules on Python files");
    // PHP (Phase 4a): its rules and the templates it does not parse.
    expect(codebase).toContain("14 on PHP files (for example eval, shell commands and backticks on changing text");
    expect(codebase).toContain("(or for .tsx, .vue, .svelte, .phtml and .erb files)");
    // Ruby (Phase 4a): its rules and the templates it does not parse.
    expect(codebase).toContain("14 on Ruby files (for example eval, shell commands and backticks with text put into them");
    expect(codebase).toContain("ERB templates are not parsed");
    // Rust (Phase 4a): its rules, unsafe blocks as information and macros not expanded.
    expect(codebase).toContain("12 on Rust files (for example shell commands with text put into them, SQL built with format!");
    expect(codebase).toContain("unsafe blocks are listed as information only, and code inside macros is not checked");
    expect(codebase).toContain("servers set to listen on every interface (listed as information only)");
    expect(codebase).toContain("cookies with Secure or HttpOnly turned off and JSON Web Tokens accepted without a signature");
    expect(codebase).toContain("ftp:// and telnet:// addresses in test, spec, fixture, example or docs folders and Ruby test files are listed as information only");
    // Languages with code rules today are not listed as coming.
    expect(ENGINES_COMING.join(" ")).not.toMatch(/Java|C\+\+|\bC\b|\bGo\b/);
  });

  it("states limits, the private-material warning and the data statement", () => {
    const { container } = render(<AboutPage />);
    const text = container.textContent!;
    expect(screen.getByRole("heading", { level: 1, name: "About and limits" })).toBeTruthy();
    expect(text).toContain("A clean result is not a guarantee");
    expect(text).toContain("attackers can probe this site");
    expect(text).toContain("Do not upload private material");
    expect(text).toContain("For code, TERVON reads the files of the repository but never runs them");
    expect(text).toContain("does not check the listed packages for known problems");
    expect(text).toContain("The codebase engine also applies fixed rules only");
    expect(screen.getByRole("heading", { name: "Data" })).toBeTruthy();
    expect(text).not.toMatch(/\bsafe\b/i);
  });

  it("describes the platform and the plug-in accurately", () => {
    const text = render(<AboutPage />).container.textContent!;
    expect(text).toContain("TERVON is a cybersecurity analysis platform");
    expect(text).not.toMatch(/\bAI\b/);
    expect(text).toContain("It does not use a model");
    expect(text).toContain("the TERVON browser plug-in can send an address or page structure");
    expect(text).toContain("load it unpacked; it is not in the Chrome Web Store");
    expect(text).toContain("The TERVON VS Code extension can send the open folder, only when you run its command and confirm the file list");
    expect(text).toContain("it is not in the VS Code Marketplace");
    expect(text).not.toContain("not available yet");
  });

  it("test_about_data_statement_matches_the_readme_retention_wording", () => {
    render(<AboutPage />);
    const data = within(screen.getByRole("list", { name: "Data" })).getAllByRole("listitem").map((li) => li.textContent);
    expect(data).toEqual([
      "The file or text you submit is deleted from the database as soon as its analysis ends.",
      "The results can quote parts of it: links, addresses, short excerpts and the file name.",
      "Demo results are deleted when the demo session ends, one hour after it starts.",
      "Results of registered accounts are not deleted automatically.",
      "Copies may remain briefly in database storage until Postgres vacuums.",
      "To limit abuse, TERVON's database keeps a keyed hash of your IP address, never the address itself. The hash changes every day and its counters are deleted after two hours. The servers or proxies that host TERVON may keep their own access logs.",
    ]);
    const text = document.body.textContent!;
    expect(text).not.toContain("deleted as soon as its analysis finishes");
    expect(text).not.toContain("together with everything else");
  });
});
