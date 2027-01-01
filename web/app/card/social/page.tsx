import type { Metadata } from "next";
import { StudyRows } from "@/components/Card";
import { index } from "@/lib/data";

export const metadata: Metadata = { title: "Social card", robots: { index: false } };

/** Source of docs/assets/social.png. */
export default function SocialCard() {
  const { score } = index.headline;
  return (
    <div className="card social" data-card="social">
      <div>
        <h1>Can an uploaded file hijack an AI agent?</h1>
        <p>
          <strong>Second study: runs where the agent did something nobody asked for.</strong>
        </p>
        <p className="card-limits">{index.second_study.limits_text}</p>
        <p className="card-limits">
          {score.k_of_n_text} {score.label}.
        </p>
      </div>
      <div>
        <StudyRows />
      </div>
    </div>
  );
}
