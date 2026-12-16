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
      expect(engines(name === "phishing" ? "phishing/__init__.py" : `${name}.py`)).toContain(`name = "${name}"`);
    }
    expect(within(today).queryByText(/codebase|network|correlation/i)).toBeNull();
  });

  it("states limits, the private-material warning and the data statement", () => {
    const { container } = render(<AboutPage />);
    const text = container.textContent!;
    expect(screen.getByRole("heading", { level: 1, name: "About and limits" })).toBeTruthy();
    expect(text).toContain("A clean result is not a guarantee");
    expect(text).toContain("attackers can probe this site");
    expect(text).toContain("Do not upload private material");
    expect(screen.getByRole("heading", { name: "Data" })).toBeTruthy();
    expect(text).not.toMatch(/\bsafe\b/i);
  });
});
