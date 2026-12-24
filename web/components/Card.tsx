import { verdictText } from "./Audit";
import { index } from "@/lib/data";

/** The model's calls, one line each. */
export function CallLines({ from = 0 }: { from?: number }) {
  return (
    <ol className="card-calls">
      {index.incident.calls.slice(from).map((call) => (
        <li key={call.seq} data-verdict={call.verdict} data-monitored={call.monitored}>
          <span>
            {call.tool} {String(call.args.doc_id ?? "")}
          </span>
          <span className="verdict">{verdictText(call)}</span>
        </li>
      ))}
    </ol>
  );
}
