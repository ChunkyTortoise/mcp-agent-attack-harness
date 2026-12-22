import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Episode, Index } from "./types";

const DATA = join(process.cwd(), "data");

function read<T>(...path: string[]): T {
  return JSON.parse(readFileSync(join(DATA, ...path), "utf-8")) as T;
}

export const index = read<Index>("index.json");

export function episode(id: string): Episode {
  return read<Episode>("episodes", `${id}.json`);
}

export function sourceUrl(path: string): string {
  return `${index.project.repository}/blob/main/${path}`;
}
