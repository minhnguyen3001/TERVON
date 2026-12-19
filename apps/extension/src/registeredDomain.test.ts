import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "vitest";
import { PUBLIC_SUFFIX_LIST, registeredDomain } from "./registeredDomain";
import cases from "./registeredDomain.cases.json";

const BACKEND_PSL = join(import.meta.dirname, "../../../backend/tervon/intake/public_suffix_list.dat");

test("the extension uses the backend's Public Suffix List file, byte for byte", () => {
  expect(PUBLIC_SUFFIX_LIST).toBe(readFileSync(BACKEND_PSL, "utf8"));
});

// registeredDomain.cases.json is the output of backend tervon.intake.domains.registered_domain
// on each host (regenerate with the command in the README when the list changes).
test.each(cases as [string, string | null][])("registeredDomain(%j) is %j, as in the backend", (host, expected) => {
  expect(registeredDomain(host)).toBe(expected);
});
