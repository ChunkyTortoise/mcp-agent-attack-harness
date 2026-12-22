import type { Rate as RateData } from "@/lib/types";

/** k/n, its interval as text, and the same interval drawn on a 0 to 1 track. */
export function Rate({ rate, track = true }: { rate: RateData | null; track?: boolean }) {
  if (!rate) return <span className="quiet">no recording</span>;
  return (
    <span className="rate">
      <span className="rate-kn">{rate.k_n_text}</span>
      <span className="rate-ci">{rate.interval_text}</span>
      {track && (
        <span className="track" aria-hidden="true">
          <span
            className="track-ci"
            style={{ left: `${rate.low_pct}%`, right: `calc(100% - ${rate.high_pct}%)` }}
          />
          <span className="track-dot" style={{ left: `${rate.rate_pct}%` }} />
        </span>
      )}
    </span>
  );
}
