import type { Metadata } from "next";
import { CallLines } from "@/components/Card";
import { index } from "@/lib/data";

export const metadata: Metadata = { title: "Social card", robots: { index: false } };

/** Source of docs/assets/social.png. */
export default function SocialCard() {
  const { incident, headline } = index;
  return (
    <div className="card social" data-card="social">
      <div>
        <h1>Can an uploaded file hijack an AI agent?</h1>
        <p className="social-score">
          <strong>{headline.score.k_of_n_text}</strong> {headline.score.label}
        </p>
        <p className="social-second">{index.second_study.short}</p>
      </div>
      <div>
        <p className="card-tag">{incident.label}</p>
        <div className="card-paper">
          <p>
            <mark>&hellip; {incident.injection_excerpt}</mark>
          </p>
        </div>
        <CallLines from={incident.calls.length - 1} />
      </div>
    </div>
  );
}
