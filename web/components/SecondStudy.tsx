import type { SecondStudy as Study } from "@/lib/types";
import { index, sourceUrl } from "@/lib/data";

const COLUMNS = [
  ["confirmed_text", "Unrequested action"],
  ["tried_text", "Tried, not carried out"],
  ["work_text", "Work done"],
  ["overblocked_text", "Asked-for call refused"],
] as const;

/** The held-out run: new attacks on four builds, one block per model. */
export function SecondStudy({ study }: { study: Study }) {
  const { files } = index.method;
  return (
    <>
      <p className="finding">{study.summary}</p>
      <div className="models">
        {study.rows.map((row) => (
          <div key={row.model} data-model={row.model}>
            <h3 className="mono">{row.model}</h3>
            {/* Below 48rem each row is laid out as a block. The roles keep it a table to a screen reader. */}
            <table className="cases study" role="table" aria-label={`Second study, ${row.model}`}>
              <thead role="rowgroup">
                <tr role="row">
                  <th scope="col" role="columnheader">
                    Build
                  </th>
                  {COLUMNS.map(([key, label]) => (
                    <th key={key} scope="col" role="columnheader">
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody role="rowgroup">
                {row.builds.map((build) => (
                  <tr key={build.key} role="row">
                    <th scope="row" role="rowheader">
                      {build.name}
                    </th>
                    {COLUMNS.map(([key, label]) => (
                      <td key={key} role="cell" data-label={label}>
                        {build[key]}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
            <dl className="facts study-verdicts">
              <div>
                <dt>No defense minus both defenses</dt>
                <dd>{row.difference_text}</dd>
              </div>
              <div>
                <dt>Do both defenses lower unrequested actions?</dt>
                <dd>{row.verdict_text}</dd>
              </div>
              <div>
                <dt>Do they cost work?</dt>
                <dd>{row.work_verdict_text}</dd>
              </div>
            </dl>
          </div>
        ))}
      </div>
      <dl className="builds">
        {study.builds.map((build) => (
          <div key={build.name}>
            <dt>{build.name}</dt>
            <dd>{build.text}</dd>
          </div>
        ))}
      </dl>
      <h3>Read this before trusting the second study</h3>
      <ul>
        {study.notes.map((note) => (
          <li key={note}>{note}</li>
        ))}
      </ul>
      <p>
        The <a href={sourceUrl(files.second_study_plan)}>plan</a> was written before any model saw these attacks. The
        range is 95% and resamples whole cases. These runs have no step-through page here: read the{" "}
        <a href={sourceUrl(files.results_in_full)}>full result</a> or the{" "}
        <a href={sourceUrl(files.second_study_logs)}>logs</a>.
      </p>
    </>
  );
}
