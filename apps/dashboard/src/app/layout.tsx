import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";
import AppShell from "@/components/AppShell";
import "./globals.css";

export const metadata: Metadata = {
  title: "TERVON",
  description: "TERVON cybersecurity intelligence platform",
};

// Render per request: the Content-Security-Policy nonce (src/proxy.ts) cannot exist in a page built ahead of time.
export default async function RootLayout({ children }: { children: ReactNode }) {
  await connection();
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
