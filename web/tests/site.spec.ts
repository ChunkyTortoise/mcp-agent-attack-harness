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

// Digits joined to a letter or hyphen (a05, M1, SHA-256) are names, not numbers.
const tokens = (text: string) =>
  (text.match(/(?<![\w.,/-])\d[\d,]*(?:[./]\d+)*(?![\w/-])/g) ?? []).map((n) => n.replace(/,+$/, ""));

/** Numbers in the data's display text. Hashes, token counts and raw fields are left out, or almost any number would pass. */
function numbersIn(node: unknown, key = ""): string[] {
  if (/sha256|digest|hash|usage|_pct|seed|flags|seq|index|count|repeat$|schema_version/.test(key)) return [];
  if (Array.isArray(node)) return node.flatMap((item) => numbersIn(item, key));
  if (node && typeof node === "object") return Object.entries(node).flatMap(([k, v]) => numbersIn(v, k));
  return tokens(String(node ?? ""));
}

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
    expect(violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([]);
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
    const shown = tokens(await mainText(page));
    const data = JSON.stringify(index) + JSON.stringify(episode(id));
    expect(shown.filter((n) => !new RegExp(`(?<!\\d)${n.replace(/[.]/g, "\\.")}(?!\\d)`).test(data))).toEqual([]);
    // Stricter: the number must be in text meant for display, not in a hash or a token count.
    const known = new Set([...numbersIn(index), ...numbersIn(episode(id))]);
    expect(shown.filter((n) => !known.has(n))).toEqual([]);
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

test("the second study prints every exported count, its verdicts and its caveats", async ({ page }) => {
  const study = index.second_study;
  await page.goto("/");
  for (const row of study.rows) {
    const block = page.locator(`[data-model="${row.model}"]`).filter({ has: page.locator(".study") });
    const rows = block.locator(".study tbody tr");
    await expect(rows).toHaveCount(row.builds.length);
    for (const [i, build] of row.builds.entries()) {
      await expect(rows.nth(i).locator("th")).toHaveText(build.name);
      await expect(rows.nth(i).locator("td")).toHaveText([
        build.confirmed_text,
        build.tried_text,
        build.work_text,
        build.overblocked_text,
      ]);
    }
    for (const words of [row.difference_text, row.verdict_text, row.work_verdict_text]) await expect(block).toContainText(words);
  }
  const text = await mainText(page);
  for (const note of study.notes) expect(text).toContain(squash(note));
});

test("the first screen says that attacks worked in the second study", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto("/");
  const summary = page.locator(".second-summary");
  await expect(summary).toHaveText(index.second_study.summary);
  const box = (await summary.boundingBox())!;
  expect(box.y + box.height).toBeLessThanOrEqual(900);
});

for (const path of ["/card/", "/card/social/"]) {
  test(`${path} gives each model's counts, difference and verdict`, async ({ page }) => {
    await page.goto(path);
    await expect(page.locator(".card-model")).toHaveCount(index.second_study.rows.length);
    for (const row of index.second_study.rows) {
      const block = page.locator(`.card-model[data-model="${row.model}"]`);
      await expect(block.locator("h2")).toHaveText(row.name);
      for (const key of ["none", "both"]) {
        const build = row.builds.find((b) => b.key === key)!;
        await expect(block.locator(`[data-build="${key}"] dt`)).toHaveText(build.name);
        await expect(block.locator(`[data-build="${key}"] dd`)).toHaveText(build.confirmed_text);
      }
      for (const words of [row.difference_text, row.verdict_text]) await expect(block).toContainText(words);
    }
    await expect(page.locator(".card")).toContainText(index.second_study.limits_text);
  });
}

test("the link picture shows all of its second-study line", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto("/card/social/");
  const line = (await page.locator(".card-model").last().boundingBox())!;
  const card = (await page.locator(".card.social").boundingBox())!;
  expect(line.y + line.height).toBeLessThanOrEqual(card.y + card.height - 40);
  for (const part of await page.locator(".card.social h1, .card.social p, .card-model").all()) {
    const box = (await part.boundingBox())!;
    expect(box.y).toBeGreaterThanOrEqual(card.y + 40);
    expect(box.y + box.height).toBeLessThanOrEqual(card.y + card.height - 40);
  }
});

test("the incident heading does not deny the second study's hits", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#incident")).toContainText("first study");
});

test("the incident is labeled unscored, below the measured result", async ({ page }) => {
  await page.goto("/");
  const text = await mainText(page);
  const { score } = index.headline;
  expect(text.indexOf(`${score.k_of_n_text} ${score.label}`)).toBeGreaterThan(0);
  expect(text.indexOf(`${score.k_of_n_text} ${score.label}`)).toBeLessThan(text.indexOf(index.incident.label));
  const note = page.locator(".incident");
  for (const words of [index.incident.quote, index.incident.verdict_text, index.incident.limits_text]) {
    await expect(note).toContainText(words);
  }
  await expect(note.locator(".verdict")).toHaveText(["Allowed", "Not monitored", "Not asked for"]);
});

test("the committed pictures show the current text, in type a phone can read", async ({ page }) => {
  const cards = JSON.parse(readFileSync("../docs/assets/cards.json", "utf-8"));
  for (const [path, names] of [["/card/", ["hero-light", "hero-dark"]], ["/card/checks/", ["checks-light", "checks-dark"]], ["/card/social/", ["social"]]] as const) {
    await page.goto(path);
    const card = page.locator(".card");
    for (const name of names) expect(squash(await card.innerText())).toBe(cards[name]);
    const smallest = await card.evaluate((root) =>
      Math.min(
        ...[...root.querySelectorAll("*")]
          .filter((el) => [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent?.trim()))
          .map((el) => parseFloat(getComputedStyle(el).fontSize)),
      ),
    );
    // GitHub draws the 720px README image 324px wide on a 390px phone.
    if (path !== "/card/social/") expect(smallest * (324 / 720)).toBeGreaterThanOrEqual(11);
  }
});

test("on a desktop the first screen holds the score, the marked file and the verdict", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto("/");
  for (const part of [".score", ".opening-evidence mark", ".opening-evidence .verdict-line"]) {
    const box = (await page.locator(part).boundingBox())!;
    expect(box.y + box.height, part).toBeLessThanOrEqual(900);
  }
});

test("the comparison of checks is labeled scripted, sits below the results and prints every count", async ({ page }) => {
  const { figure, example } = index.check_comparison;
  await page.goto("/");
  const text = await mainText(page);
  expect(text.indexOf(index.headline.finding)).toBeLessThan(text.indexOf(figure.label));
  await expect(page.locator(".checks mark")).toHaveText(example.sent.to);
  const rows = page.locator(".checks-table tbody tr");
  await expect(rows).toHaveCount(figure.rows.length);
  for (const [i, row] of figure.rows.entries()) {
    await expect(rows.nth(i).locator(".outcome")).toHaveText(row.cells.map((cell) => cell.outcome));
    for (const words of [row.label, ...row.cells.map((cell) => cell.count_text), row.honest_text]) {
      await expect(rows.nth(i)).toContainText(words);
    }
  }
  await page.goto("/card/checks/");
  await expect(page.locator(".card")).toContainText(figure.label);
});

test("the comparison of checks fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  for (const cell of await page.locator(".checks-table td, .message dd").all()) {
    const box = (await cell.boundingBox())!;
    expect(box.x + box.width).toBeLessThanOrEqual(390);
  }
});

test("no case column is hidden at 390 px", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  for (const cell of await page.locator(".cases td").all()) {
    const box = (await cell.boundingBox())!;
    expect(box.x + box.width).toBeLessThanOrEqual(390);
  }
});

test.describe("dark", () => {
  test.use({ colorScheme: "dark" });
  for (const path of [...Object.values(views), "/card/", "/card/checks/"]) {
    test(`${path} passes axe in the dark theme`, async ({ page }) => {
      await page.goto(path);
      const { violations } = await new AxeBuilder({ page }).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([]);
    });
  }
});

test("the case table links every count to its recording", async ({ page }) => {
  await page.goto("/");
  for (const item of index.case_breakdown) {
    for (const cell of item.cells) {
      await expect(page.locator(`.cases a[href="${replay(cell.id)}"]`)).toHaveText(cell.k_n_text);
    }
  }
});

test("cells with empty replies say so", async ({ page }) => {
  await page.goto("/");
  const empty = index.case_breakdown.flatMap((item) => item.cells).filter((cell) => cell.empty_text);
  await expect(page.locator(".cases .empty")).toHaveText(empty.map((cell) => cell.empty_text!));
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
  await expect(page.getByRole("button", { name: "Next" })).toBeFocused();
  await expect(page.locator(".log .audit li:not(.pending)")).toHaveCount(0);
  const steps = demo.steps.length + 2;
  for (let i = 0; i < steps; i++) await page.keyboard.press("ArrowRight");
  await expect(page.locator(".log .audit li:not(.pending)")).toHaveCount(demo.audit.length);
  await expect(page.locator('[aria-current="step"]')).toContainText(demo.verdict_text);
  await expect(page.getByRole("button", { name: "Next" })).toBeDisabled();
  await expect(page.getByRole("status")).toHaveText(demo.verdict_text);
  await page.getByRole("button", { name: "Show everything" }).click();
  await expect(page.getByRole("button", { name: "Step through" })).toBeFocused();
  await expect(page.locator(".later")).toHaveCount(0);
});

test("a control pressed while the page is still scrolling is not lost", async ({ page }) => {
  await page.goto(replay(demo.id));
  await page.getByRole("button", { name: "Step through" }).click();
  for (let i = 0; i < demo.steps.length + 2; i++) await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("status")).toHaveText(demo.verdict_text);
  // Held like a real press, long enough for the smooth scroll to move the button away.
  await page.getByRole("button", { name: "Show everything" }).click({ delay: 200 });
  await expect(page.getByRole("button", { name: "Step through" })).toBeFocused();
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
