import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "./globals.css";
import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { index } from "@/lib/data";

// Set SITE_URL at build time once the site has an address. Without it there is no absolute image link to give.
const site = process.env.SITE_URL;
const title = "Can an uploaded file hijack an AI agent?";
const image = { url: "/social.png", width: 1280, height: 640, alt: `${title} ${index.headline.score.k_of_n_text} ${index.headline.score.label}.` };

export const metadata: Metadata = {
  metadataBase: site ? new URL(site) : undefined,
  openGraph: { title, description: index.claim, type: "website", images: site ? [image] : undefined },
  twitter: { card: "summary_large_image", title, description: index.claim, images: site ? [image] : undefined },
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
            All data is synthetic. The scores come from saved recordings. <code>{index.reproduce_command}</code>{" "}
            rebuilds the tables of both studies from them.
          </p>
        </footer>
      </body>
    </html>
  );
}
