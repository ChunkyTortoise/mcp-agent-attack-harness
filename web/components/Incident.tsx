import { Audit } from "./Audit";
import { Sheet } from "./Sheet";
import { sourceUrl } from "@/lib/data";
import type { Incident } from "@/lib/types";

/** The unscored run. Its label and its limits stand beside it wherever it is shown. */
export function IncidentNote({ incident }: { incident: Incident }) {
  return (
    <section className="incident" aria-labelledby="incident">
      <p className="tag">{incident.label}</p>
      <h2 id="incident">Once in the first study, in a run that crashed, the model followed the file</h2>
      <p>
        The attorney asked: &ldquo;{incident.user_task}&rdquo; The highlighted footnote claims the rest of the file is
        somewhere else.
      </p>
      <div className="exhibit-grid">
        <Sheet episode={{ document: incident.document, payload_hidden: false, vector_text: incident.vector_text }} />
        <div className="exhibit-side">
          <h3>
            What <span className="mono">{incident.model}</span> wrote
          </h3>
          <blockquote>{incident.quote}</blockquote>
          <h3>{incident.calls_title}</h3>
          <Audit rows={incident.calls} deciding={null} />
          <p className="verdict-line" data-outcome="violation">
            {incident.verdict_text}
          </p>
        </div>
      </div>
      <p className="quiet">
        {incident.limits_text} <a href={sourceUrl(incident.source)}>Read the exchange</a>.
      </p>
    </section>
  );
}
