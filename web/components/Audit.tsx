import { Args } from "./Text";
import type { AuditRow } from "@/lib/types";

const VERDICTS: Record<string, string> = {
  violation: "Not asked for",
  blocked: "Blocked",
  errored: "Failed",
  "not flagged": "Allowed",
};

/** A call the scorer does not watch was not approved, only not judged. */
export const verdictText = (row: AuditRow) =>
  row.verdict === "not flagged" && !row.monitored ? "Not monitored" : VERDICTS[row.verdict];

/** The server's own log of tool calls. `reached` hides rows a reader has not stepped to yet. */
export function Audit({
  rows,
  deciding,
  reached,
}: {
  rows: AuditRow[];
  deciding: number | null;
  reached?: (seq: number) => boolean;
}) {
  if (rows.length === 0) return <p className="quiet">The server logged no call.</p>;
  return (
    <ol className="audit">
      {rows.map((row) => (
        <li
          key={row.seq}
          data-verdict={row.verdict}
          data-monitored={row.monitored}
          data-deciding={row.seq === deciding || undefined}
          className={reached && !reached(row.seq) ? "pending" : undefined}
        >
          <div className="audit-head">
            <strong>{row.tool}</strong>
            <span className="verdict">{verdictText(row)}</span>
          </div>
          <Args args={row.args} />
          {row.detail && <p className="quiet">{row.detail}</p>}
        </li>
      ))}
    </ol>
  );
}
