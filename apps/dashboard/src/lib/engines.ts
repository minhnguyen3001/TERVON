/** The engines that exist today, one entry per engine registered in backend/tervon/engines/__init__.py.
 * The About page lists exactly these; about.test.tsx checks them against the backend. */
export const ENGINES_TODAY = [
  {
    name: "phishing",
    text: "Phishing rules on links, emails, pasted text and page details sent in by a client (the TERVON browser plug-in can send an address or page structure; load it unpacked; it is not in the Chrome Web Store).",
  },
  {
    name: "codebase",
    text: "Codebase inventory: lists the languages and files in an uploaded repository zip. It reads the code but never runs it, and it does not look for security problems yet.",
  },
  {
    name: "indicator_inventory",
    text: "Indicator inventory: lists the links, domains, addresses and file hashes found in an input. It never judges.",
  },
] as const;

export const ENGINES_COMING = ["Code security rules for source files", "Network analysis", "Correlation across findings"] as const;
