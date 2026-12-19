import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";
import nextConfig from "../next.config";
import { buildCsp, proxy } from "./proxy";

const cspOf = (res: Response) => res.headers.get("content-security-policy")!;
const nonceOf = (csp: string) => /'nonce-([^']+)'/.exec(csp)![1];

describe("proxy CSP", () => {
  it("puts a different nonce in every response, in script-src and style-src", () => {
    const a = cspOf(proxy(new NextRequest("http://localhost/")));
    const b = cspOf(proxy(new NextRequest("http://localhost/")));
    expect(nonceOf(a)).not.toEqual(nonceOf(b));
    expect(a).toContain(`script-src 'self' 'nonce-${nonceOf(a)}' 'strict-dynamic'`);
    expect(a).toContain(`style-src 'self' 'nonce-${nonceOf(a)}'`);
  });

  it("denies framing, plugins and base tags", () => {
    const csp = cspOf(proxy(new NextRequest("http://localhost/about")));
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).toContain("form-action 'self'");
  });

  it("allows connections to the dashboard's own origin only", () => {
    expect(cspOf(proxy(new NextRequest("http://localhost/")))).toMatch(/connect-src 'self'(;|$)/);
  });

  it("never allows inline or eval scripts in production", () => {
    const csp = buildCsp("abc", false);
    const scriptSrc = csp.split("; ").find((d) => d.startsWith("script-src "))!;
    expect(scriptSrc).not.toContain("unsafe-inline");
    expect(scriptSrc).not.toContain("unsafe-eval");
    expect(buildCsp("abc", true)).toContain("'unsafe-eval'");
  });

  it("forwards the policy to Next on the request so it can nonce its own scripts", () => {
    const res = proxy(new NextRequest("http://localhost/"));
    expect(res.headers.get("x-middleware-request-content-security-policy")).toBe(cspOf(res));
  });

  it("keeps response compression off so the live event stream is not held back", () => {
    expect(nextConfig.compress).toBe(false);
  });
});
