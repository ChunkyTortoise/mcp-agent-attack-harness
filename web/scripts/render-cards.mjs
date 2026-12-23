// Takes the README images and the social card from the built site.
// Run after `pnpm --dir web build`: node web/scripts/render-cards.mjs
import { spawn } from "node:child_process";
import { copyFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "@playwright/test";

const WEB = join(import.meta.dirname, "..");
const ASSETS = join(WEB, "..", "docs", "assets");
const PORT = 4199;
const CARDS = [
  { name: "hero-light", path: "/card/", scheme: "light", scale: 2 },
  { name: "hero-dark", path: "/card/", scheme: "dark", scale: 2 },
  { name: "checks-light", path: "/card/checks/", scheme: "light", scale: 2 },
  { name: "checks-dark", path: "/card/checks/", scheme: "dark", scale: 2 },
  { name: "social", path: "/card/social/", scheme: "light", scale: 1 },
];

const server = spawn("node", [join(WEB, "tests", "serve.mjs"), String(PORT)], { stdio: "inherit" });
const browser = await chromium.launch();
try {
  const text = {};
  for (const { name, path, scheme, scale } of CARDS) {
    const page = await browser.newPage({
      viewport: { width: 1400, height: 1400 },
      colorScheme: scheme,
      deviceScaleFactor: scale,
    });
    for (let tries = 0; ; tries++) {
      try {
        await page.goto(`http://127.0.0.1:${PORT}${path}`, { waitUntil: "networkidle" });
        break;
      } catch (error) {
        if (tries > 20) throw error;
        await new Promise((done) => setTimeout(done, 100));
      }
    }
    await page.evaluate(() => document.fonts.ready);
    const card = page.locator(".card");
    await card.screenshot({ path: join(ASSETS, `${name}.png`) });
    text[name] = (await card.innerText()).replace(/\s+/g, " ").trim();
    await page.close();
  }
  // The browser tests compare this with the page, so an out-of-date picture fails.
  writeFileSync(join(ASSETS, "cards.json"), JSON.stringify(text, null, 1) + "\n");
  copyFileSync(join(ASSETS, "social.png"), join(WEB, "public", "social.png"));
} finally {
  await browser.close();
  server.kill();
}
