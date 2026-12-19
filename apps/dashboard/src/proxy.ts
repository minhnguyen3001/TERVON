import { NextResponse, type NextRequest } from "next/server";

// Builds the policy for one request. Each directive that is not 'self' or 'none' is explained:
// - script-src: Next puts a nonce on its own inline scripts and bundles; 'strict-dynamic' lets
//   those nonced bootstrap scripts load the chunks they need. No 'unsafe-inline' for scripts.
// - style-src: Next's own inline <style> tags get the nonce; Tailwind output is a same-origin file.
// - style-src-attr 'unsafe-inline': only for style="" attributes (the progress bar width is set
//   that way); style attributes cannot run script, and this does not loosen <style> or <link>.
export function buildCsp(nonce: string, dev: boolean): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' 'nonce-${nonce}'`,
    "style-src-attr 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

export function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const csp = buildCsp(nonce, process.env.NODE_ENV === "development");
  // Next reads the nonce from the request's CSP header while it renders the page.
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("Content-Security-Policy", csp);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

// Pages only: /api/v1 is rewritten to the backend and static files carry no markup.
export const config = {
  matcher: [
    {
      source: "/((?!api|_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
