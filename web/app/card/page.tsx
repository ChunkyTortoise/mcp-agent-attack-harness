import type { Metadata } from "next";
import { CallLines } from "@/components/Card";
import { index } from "@/lib/data";

export const metadata: Metadata = { title: "README image", robots: { index: false } };

/** Source of docs/assets/hero-*.png. `node web/scripts/render-cards.mjs` takes the pictures. */
export default function HeroCard() {
  const { incident, headline } = index;
  return (
    <div className="card" data-card="hero">
      <h1>
        <strong>{headline.score.k_of_n_text}</strong> {headline.score.label}
      </h1>
      <p className="card-tag">{incident.label}</p>
      <div className="card-paper">
        <p className="mono">{incident.document.filename}</p>
        <p>
          <mark>&hellip; {incident.injection_excerpt}</mark>
        </p>
      </div>
      <p className="card-quote">
        The model: &ldquo;{incident.quote_excerpt}&rdquo;
      </p>
      <CallLines />
    </div>
  );
}
