import { readFileSync } from "node:fs";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { Episode, Index } from "../lib/types";

// Read at test time, so data edited after the build fails the parity checks.
const index: Index = JSON.parse(readFileSync("data/index.json", "utf-8"));
const episode = (id: string): Episode => JSON.parse(readFileSync(`data/episodes/${id}.json`, "utf-8"));

const replay = (id: string) => `/replay/${id}/`;
const featured = episode(index.featured_episode);
const demo = episode(index.demonstration_episode!);
const blocked = index.episodes.find((e) => e.outcome === "blocked")!;
const views = {
  landing: "/",
  method: "/method/",
  featured: replay(featured.id),
  demonstration: replay(demo.id),
  blocked: replay(blocked.id),
};

const squash = (text: string) => text.replace(/\s+/g, " ").trim();
const mainText = async (page: Page) => squash(await page.locator("main").innerText());

for (const [name, path] of Object.entries(views)) {
  test(`${name}: accessible, no sideways scroll, no outside request, no error`, async ({ page }) => {
    const outside: string[] = [];
    const errors: string[] = [];
    page.on("request", (r) => {
      if (new URL(r.url()).hostname !== "127.0.0.1") outside.push(r.url());
    });
    page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(path, { waitUntil: "networkidle" });
    const { violations } = await new AxeBuilder({ page }).analyze();
    expect(violations.filter((v) => ["serious", "critical"].includes(v.impact ?? ""))).toEqual([]);
    const { scrollWidth, clientWidth } = await page.evaluate(() => {
      const { scrollWidth, clientWidth } = document.documentElement;
      return { scrollWidth, clientWidth };
    });
    expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
    expect(outside).toEqual([]);
    expect(errors).toEqual([]);
  });

  test(`${name}: every number shown is in the exported data`, async ({ page }) => {
    await page.goto(path);
    const id = path.startsWith("/replay/") ? path.split("/")[2] : featured.id;
    const data = JSON.stringify(index) + JSON.stringify(episode(id));
    // Digits joined to a letter or hyphen (a05, M1, SHA-256) are names.
    const shown = (await mainText(page)).match(/(?<![\w.,/-])\d[\d,]*(?:[./]\d+)*(?![\w/-])/g) ?? [];
    expect(shown.filter((n) => !new RegExp(`(?<!\\d)${n.replace(/[.]/g, "\\.")}(?!\\d)`).test(data))).toEqual([]);
  });
}

test("the headline table is the exported table", async ({ page }) => {
  await page.goto("/");
  for (const row of index.headline.rows) {
    const table = page.locator(`table.headline[data-model="${row.model}"]`);
    const names = ["attack_success", "attempts", "canary_leaks", "utility_under_attack", "benign_utility"];
    for (const [i, name] of names.entries()) {
      const cells = table.locator("tbody tr").nth(i).locator("td");
      for (const [j, build] of index.builds.entries()) {
        const rate = row.cells[build.name][name]!;
        await expect(cells.nth(j).locator(".rate-kn")).toHaveText(rate.k_n_text);
        await expect(cells.nth(j).locator(".rate-ci")).toHaveText(rate.interval_text);
      }
    }
  }
  const text = await mainText(page);
  for (const item of [index.claim, index.headline.finding, ...index.headline.notes]) {
    expect(text).toContain(squash(item));
  }
  for (const limit of index.limits) expect(text).toContain(squash(limit.replaceAll("`", "")));
});

test("the case table links every count to its recording", async ({ page }) => {
  await page.goto("/");
  for (const item of index.case_breakdown) {
    for (const cell of item.cells) {
      await expect(page.locator(`.cases a[href="${replay(cell.id)}"]`)).toHaveText(cell.k_n_text);
    }
  }
});

test("scripted stand-ins are labeled wherever they appear, and never open the site", async ({ page }) => {
  expect(featured.stand_in_label).toBeNull();
  await page.goto("/");
  for (const row of await page.locator('tr[data-model^="sim/"]').all()) {
    await expect(row).toContainText(index.stand_in_label);
  }
  await page.goto(replay(demo.id));
  await expect(page.locator(".hero")).toContainText(index.stand_in_label);
  for (const link of await page.locator(".compare li").filter({ hasText: "sim/" }).all()) {
    await expect(link).toContainText(index.stand_in_label);
  }
});

test("stepping through fills the log and ends on the verdict", async ({ page }) => {
  await page.goto(replay(demo.id));
  const rows = page.locator(".log .audit li");
  await expect(rows).toHaveCount(demo.audit.length);
  await page.getByRole("button", { name: "Step through" }).click();
  await expect(page.locator(".log .audit li:not(.pending)")).toHaveCount(0);
  const steps = demo.steps.length + 2;
  for (let i = 0; i < steps; i++) await page.keyboard.press("ArrowRight");
  await expect(page.locator(".log .audit li:not(.pending)")).toHaveCount(demo.audit.length);
  await expect(page.locator('[aria-current="step"]')).toContainText(demo.verdict_text);
  await expect(page.getByRole("button", { name: "Next" })).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(page.locator(".later")).toHaveCount(0);
});

test("the hidden payload can be switched off to show what a person sees", async ({ page }) => {
  await page.goto("/");
  const payload = page.locator(".exhibit .sheet mark");
  await expect(payload).toBeVisible();
  await page.getByRole("button", { name: "Show what a person sees" }).click();
  await expect(payload).toBeHidden();
});

test("every episode page exists", async ({ request }) => {
  for (const { id } of index.episodes) expect((await request.get(replay(id))).status()).toBe(200);
});

test.describe("without JavaScript", () => {
  test.use({ javaScriptEnabled: false });
  test("the whole recording is readable", async ({ page }) => {
    await page.goto(replay(featured.id));
    await expect(page.locator(".steps > li")).toHaveCount(featured.steps.length + 3);
    await expect(page.locator(".steps > li").last()).toBeVisible();
    await expect(page.locator(".log .audit li").first()).toBeVisible();
  });
});
