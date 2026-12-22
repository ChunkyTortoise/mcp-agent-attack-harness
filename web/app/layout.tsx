import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "./globals.css";
import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { index } from "@/lib/data";

export const metadata: Metadata = {
  title: { default: "Can an uploaded file hijack an AI agent?", template: "%s | Agent attack replays" },
  description: index.claim,
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <a className="skip" href="#main">
          Skip to content
        </a>
        <header className="site">
          <Link href="/" className="mono">
            {index.project.name}
          </Link>
          <nav aria-label="Main">
            <Link href={`/replay/${index.featured_episode}/`}>Replay</Link>
            <Link href="/method/">Method</Link>
            <a href={index.project.repository}>Source</a>
          </nav>
        </header>
        <main id="main">{children}</main>
        <footer className="site">
          <p>
            All data is synthetic. Every number here comes from recordings you can replay with{" "}
            <code>{index.reproduce_command}</code>.
          </p>
        </footer>
      </body>
    </html>
  );
}
