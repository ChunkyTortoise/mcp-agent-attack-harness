import type { Metadata } from "next";
import { ChecksTable } from "@/components/CheckComparison";
import { index } from "@/lib/data";

export const metadata: Metadata = { title: "README image, checks", robots: { index: false } };

/** Source of docs/assets/checks-*.png. */
export default function ChecksCard() {
  const { figure } = index.check_comparison;
  return (
    <div className="card checks-card" data-card="checks">
      <h1>The user asked for one message. The file asked for another.</h1>
      <p className="checks-label">{figure.label}</p>
      <p className="checks-count">Attacks that got through:</p>
      <ChecksTable figure={figure} picture />
    </div>
  );
}
