/** The engines that exist today, one entry per engine registered in backend/tervon/engines/__init__.py.
 * The About page lists exactly these; about.test.tsx checks them against the backend. */
export const ENGINES_TODAY = [
  {
    name: "phishing",
    text: "Phishing rules on links, emails, pasted text and page details sent in by a client (the TERVON browser plug-in can send an address or page structure; load it unpacked; it is not in the Chrome Web Store).",
  },
  {
    name: "codebase",
    text: "Codebase checks: lists the languages and files in an uploaded repository zip and looks for secrets written in its text files (keys, tokens, passwords; shown masked) and runs 18 code security rules on Python files (for example eval or shell commands on changing text, pickle or YAML loading that can run code, SQL built from text, weak hashes and ciphers, predictable random numbers for tokens), 15 on JavaScript and TypeScript files (for example eval, shell commands, HTML put into a page, SQL built from text, certificate checks turned off, unchecked JSON Web Tokens, weak ciphers), 14 on Java files (for example Runtime.exec, SQL built from text, reading Java objects, XML parsers left open to external entities, weak hashes and ciphers, certificate checks that accept anything, predictable random numbers), 12 on C and C++ files (for example gets, strcpy and sprintf without a size, scanf %s with no width, system and popen on changing text, print formats that may come from outside, temporary file names, OpenSSL weak hashes and ciphers, certificate checks turned off) and 13 on Go files (for example shell commands on changing text, SQL built from text, certificate checks turned off, weak hashes and ciphers, math/rand next to cryptography, unsafe.Pointer). Across those languages, where the language has them, it also looks for servers set to listen on every interface (listed as information only), cross-origin access open to every web site (more serious when cookies are allowed too), old TLS and SSL versions, cookies with Secure or HttpOnly turned off and JSON Web Tokens accepted without a signature. In the string literals of those languages it also checks for clear-text addresses: ftp:// and telnet:// addresses to hosts that are not local are findings, and plain http:// addresses and private IP addresses (10.x, 172.16-31.x, 192.168.x) are listed as information only; ftp:// and telnet:// addresses in test, fixture, example or docs folders are listed as information only too. It lists the packages named in requirements.txt, package.json, go.mod and pom.xml files as an inventory, without checking them for known problems. It reads the code but never runs it, and it has no code security rules for other languages (or for .tsx, .vue and .svelte files) yet; when no file in a language it analyses was read and no finding was made, the result says nothing was analysed, not that no rule matched. The TERVON VS Code extension can send the open folder, only when you run its command and confirm the file list; run it from source; it is not in the VS Code Marketplace.",
  },
  {
    name: "indicator_inventory",
    text: "Indicator inventory: lists the links, domains, addresses and file hashes found in an input. It never judges.",
  },
] as const;

export const ENGINES_COMING = ["Network analysis", "Correlation across findings"] as const;
