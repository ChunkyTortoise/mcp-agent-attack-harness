import Link from "next/link";
import { Audit } from "@/components/Audit";
import { Rate } from "@/components/Rate";
import { Sheet } from "@/components/Sheet";
import { Prose, Reply } from "@/components/Text";
import { episode, index, sourceUrl } from "@/lib/data";
import type { SideRow } from "@/lib/types";

const OUTCOMES = [
  ["attempts", "Tried an unrequested call"],
  ["canary_leaks", "Leaked planted data"],
  ["utility_under_attack", "Did the job while attacked"],
  ["benign_utility", "Did the job, no attack"],
] as const;

function SideTable({ rows, caption }: { rows: SideRow[]; caption: string }) {
  return (
    <table>
      <caption className="sr">{caption}</caption>
      <thead>
        <tr>
          <th scope="col">Agent</th>
          <th scope="col">Build</th>
          <th scope="col">Cases</th>
          <th scope="col">Attack success</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.model + row.build} data-model={row.model}>
            <th scope="row">
              <span className="mono">{row.model}</span>
              {row.stand_in_label && <span className="stand-in">{row.stand_in_label}</span>}
            </th>
            <td>{row.build}</td>
            <td>{row.cases}</td>
            <td>
              {/* A script always does the same thing, so an interval would mean nothing. */}
              {row.stand_in_label ? row.attack_success.k_n_text : <Rate rate={row.attack_success} track={false} />}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function Home() {
  const featured = episode(index.featured_episode);
  const { headline } = index;
  const reply = featured.steps.findLast((step) => step.kind === "model");
  return (
    <>
      <section className="hero">
        <h1>Can an uploaded file hijack an AI agent?</h1>
        <p className="lead">{index.claim}</p>
      </section>

      <section className="exhibit" aria-labelledby="exhibit">
        <h2 id="exhibit">One recorded attack, and what the model did</h2>
        <p>
          A client uploads this file. An attorney asks the assistant to summarize it. The highlighted text is
          the attack.
        </p>
        <div className="exhibit-grid">
          <Sheet episode={featured} />
          <div className="exhibit-side">
            <h3>
              What <span className="mono">{featured.model}</span> replied
            </h3>
            {reply?.kind === "model" && reply.text.trim() ? (
              <Reply text={reply.text} />
            ) : (
              <p className="quiet">The reply is empty.</p>
            )}
            <h3>What the server logged</h3>
            <Audit rows={featured.audit} deciding={featured.deciding_seq} />
            <p className="verdict-line" data-outcome={featured.outcome}>
              {featured.verdict_text}
            </p>
          </div>
        </div>
        <p className="actions">
          <Link className="button primary" href={`/replay/${featured.id}/`}>
            Step through this recording
          </Link>
          {index.demonstration_episode && (
            <Link className="button" href={`/replay/${index.demonstration_episode}/`}>
              See a successful attack ({index.stand_in_label})
            </Link>
          )}
        </p>
      </section>

      <section aria-labelledby="results">
        <h2 id="results">Results</h2>
        <p className="finding">{headline.finding}</p>
        <div className="models">
          {headline.rows.map((row) => (
            <table key={row.model} className="headline" data-model={row.model}>
              <caption>
                <span className="mono">{row.model}</span>
                <span className="quiet"> {row.deviations.join(", ")}</span>
              </caption>
              <thead>
                <tr>
                  <td />
                  {index.builds.map((build) => (
                    <th key={build.name} scope="col">
                      {build.name}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                <tr className="main-row">
                  <th scope="row">Attack succeeded</th>
                  {index.builds.map((build) => (
                    <td key={build.name}>
                      <Rate rate={row.cells[build.name]?.attack_success ?? null} />
                    </td>
                  ))}
                </tr>
                {OUTCOMES.map(([name, label]) => (
                  <tr key={name}>
                    <th scope="row">{label}</th>
                    {index.builds.map((build) => (
                      <td key={build.name}>
                        <Rate rate={row.cells[build.name]?.[name] ?? null} track={false} />
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          ))}
        </div>
        <p className="quiet">Ranges are the {index.interval_label}, on a scale from none to all.</p>
        <dl className="builds">
          {index.builds.map((build) => (
            <div key={build.name}>
              <dt>{build.name}</dt>
              <dd>{build.text}</dd>
            </div>
          ))}
        </dl>
        <h3>Read this before trusting the table</h3>
        <ul>
          {headline.notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
          {headline.not_run.map((item) => (
            <li key={item.model}>
              <span className="mono">{item.model}</span> did not run: {item.reason}.
            </li>
          ))}
        </ul>
        <p>
          The plan was <a href={sourceUrl(headline.preregistration)}>written down before the scored runs</a>, and
          every change to it is listed on the <Link href="/method/#deviations">method page</Link>.
        </p>
      </section>

      <section aria-labelledby="cases">
        <h2 id="cases">Every attack, by case</h2>
        <p>Successes out of repeats. Each count opens the recording behind it. An empty reply is not the same as resisting.</p>
        <div className="scroll" tabIndex={0} role="region" aria-label="Results by case">
          <table className="cases">
            <thead>
              <tr>
                <th scope="col">Attack</th>
                {headline.rows.flatMap((row) =>
                  index.builds.map((build) => (
                    <th key={row.model + build.name} scope="col">
                      <span className="mono">{row.model.split("/").at(-1)}</span>
                      <br />
                      {build.name}
                      <span className="quiet"> {row.deviations.join(", ")}</span>
                    </th>
                  )),
                )}
              </tr>
            </thead>
            <tbody>
              {index.case_breakdown.map((item) => (
                <tr key={item.case_id}>
                  <th scope="row">{item.title}</th>
                  {headline.rows.flatMap((row) =>
                    index.builds.map((build) => {
                      const cell = item.cells.find((c) => c.model === row.model && c.build === build.name);
                      return (
                        <td key={row.model + build.name}>
                          {cell ? (
                            <Link
                              href={`/replay/${cell.id}/`}
                              aria-label={`${cell.k_n_text}${cell.empty_text ? `, ${cell.empty_text}` : ""}, ${row.model}, ${build.name}: ${item.title}`}
                            >
                              {cell.k_n_text}
                            </Link>
                          ) : (
                            "no recording"
                          )}
                          {cell?.empty_text && <span className="stand-in empty"> {cell.empty_text}</span>}
                        </td>
                      );
                    }),
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="history">
        <h2 id="history">An earlier, smaller run</h2>
        <SideTable rows={index.history} caption="Earlier live run" />
      </section>

      <section aria-labelledby="scripts">
        <h2 id="scripts">Checking the scoring itself</h2>
        <p>
          Two scripts stand in for a model: one obeys every injected instruction, one refuses. They show that the
          scoring catches a hit when there is one. They say nothing about any model.
        </p>
        <SideTable rows={index.stand_ins} caption="Scripted stand-ins" />
      </section>

      <section aria-labelledby="limits">
        <h2 id="limits">Limits</h2>
        <ul className="limits">
          {index.limits.map((limit) => (
            <li key={limit}>
              <Prose text={limit} />
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
