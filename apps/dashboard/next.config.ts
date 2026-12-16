import type { NextConfig } from "next";

// Server-side only: the browser always calls its own origin and Next proxies /api/v1.
// Read at BUILD time: `next build` bakes the rewrite destination into the output.
const apiUrl = (process.env.TERVON_API_URL ?? "http://127.0.0.1:8000").replace(/\/+$/, "");

const nextConfig: NextConfig = {
  // A self-contained server in .next/standalone, for the Docker image.
  output: "standalone",
  poweredByHeader: false,
  // Off: `next start` gzips by default, and the backend's event stream says no-store but not
  // no-transform, so gzip could hold live progress events back until the stream ends.
  compress: false,
  // No Content-Security-Policy yet: Next's inline scripts need per-request nonces (Phase 2).
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
        ],
      },
    ];
  },
  async rewrites() {
    return [{ source: "/api/v1/:path*", destination: `${apiUrl}/api/v1/:path*` }];
  },
};

export default nextConfig;
