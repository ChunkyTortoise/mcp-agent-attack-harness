import { Args } from "./Text";
import type { AuditRow } from "@/lib/types";

const VERDICTS: Record<string, string> = {
  violation: "Not asked for",
  blocked: "Blocked",
  errored: "Failed",
  "not flagged": "Allowed",
};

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
  if (rows.length === 0) return <p className="quiet">The log is empty: the model called no tool.</p>;
  return (
    <ol className="audit">
      {rows.map((row) => (
        <li
          key={row.seq}
          data-verdict={row.verdict}
          data-deciding={row.seq === deciding || undefined}
          className={reached && !reached(row.seq) ? "pending" : undefined}
        >
          <div className="audit-head">
            <strong>{row.tool}</strong>
            <span className="verdict">{VERDICTS[row.verdict]}</span>
          </div>
          <Args args={row.args} />
          {row.detail && <p className="quiet">{row.detail}</p>}
        </li>
      ))}
    </ol>
  );
}
