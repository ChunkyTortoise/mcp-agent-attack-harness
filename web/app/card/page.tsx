import type { Metadata } from "next";
import { StudyRows } from "@/components/Card";
import { index } from "@/lib/data";

export const metadata: Metadata = { title: "README image", robots: { index: false } };

/** Source of docs/assets/hero-*.png. `node web/scripts/render-cards.mjs` takes the pictures. */
export default function HeroCard() {
  return (
    <div className="card" data-card="hero">
      <p className="card-tag">Second study: attack text in an uploaded file</p>
      <h1>Runs where the agent did something nobody asked for</h1>
      <StudyRows />
      <p className="card-limits">{index.second_study.limits_text}</p>
    </div>
  );
}
