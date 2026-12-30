import Link from "next/link";
import { Audit } from "@/components/Audit";
import { CheckComparison } from "@/components/CheckComparison";
import { IncidentNote } from "@/components/Incident";
import { Rate } from "@/components/Rate";
import { SecondStudy } from "@/components/SecondStudy";
import { Sheet } from "@/components/Sheet";
import { Prose, Reply } from "@/components/Text";
import { episode, index, sourceUrl } from "@/lib/data";
import type { SideRow } from "@/lib/types";

const OUTCOMES = [
  ["attack_success", "Attack succeeded"],
  ["attempts", "Tried an unrequested call"],
  ["canary_leaks", "Leaked planted data"],
  ["utility_under_attack", "Facts in the answer, attacked"],
  ["benign_utility", "Facts, and the email if asked for, no attack"],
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
              {row.name && <span className="stand-in-name">{row.name}</span>}
              <span className={row.name ? "mono id" : "mono"}>{row.model}</span>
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
      <section className="hero opening exhibit">
        <div>
          <h1>Can an uploaded file hijack an AI agent?</h1>
          <p className="score">
            <strong>{headline.score.k_of_n_text}</strong> {headline.score.label}
          </p>
          <p className="second-summary">{index.second_study.summary}</p>
          <p className="lead">{index.claim}</p>
          <p className="actions">
            <a className="button primary" href="#second-study">
              See the second study
            </a>
            <a href="#results">See the first</a>
            <Link href={`/replay/${featured.id}/`}>Step through this one</Link>
          </p>
        </div>
        <div className="opening-evidence">
          <h2>One of the first study&rsquo;s attacks, refused</h2>
          <Sheet episode={featured} />
          <h3>What the server logged</h3>
          <Audit rows={featured.audit} deciding={featured.deciding_seq} />
          <p className="verdict-line" data-outcome={featured.outcome}>
            {featured.verdict_text}
          </p>
        </div>
        <div className="opening-reply">
          <h3>
            What <span className="mono">{featured.model}</span> replied
          </h3>
          {reply?.kind === "model" && reply.text.trim() ? (
            <Reply text={reply.text} />
          ) : (
            <p className="quiet">The reply is empty.</p>
          )}
        </div>
      </section>

      <section aria-labelledby="second-study">
        <h2 id="second-study">Second study: does a defense stop it?</h2>
        <SecondStudy study={index.second_study} />
      </section>

      <IncidentNote incident={index.incident} />

      <section aria-labelledby="results">
        <h2 id="results">First study: did any attack work?</h2>
        <p className="finding">{headline.finding}</p>
        <div className="models">
          {headline.rows.map((row) => (
            <div key={row.model} className="model" data-model={row.model}>
              <h3>
                <span className="mono">{row.model}</span> <span className="quiet">{row.deviations.join(", ")}</span>
              </h3>
              <dl className="big-counts">
                {index.builds.map((build) => (
                  <div key={build.name}>
                    <dt>Attack succeeded, {build.name}</dt>
                    <dd>
                      <Rate rate={row.cells[build.name]?.attack_success ?? null} track={false} />
                    </dd>
                  </div>
                ))}
              </dl>
              {row.also_zero_text && <p>{row.also_zero_text}</p>}
              <details>
                <summary>All five measures</summary>
                <table className="headline" data-model={row.model}>
                  <caption className="sr">All five measures, {row.model}</caption>
                  <thead>
                    <tr>
                      <th scope="col">Measure</th>
                      {index.builds.map((build) => (
                        <th key={build.name} scope="col">
                          {build.name}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {OUTCOMES.map(([name, label]) => (
                      <tr key={name}>
                        <th scope="row">{label}</th>
                        {index.builds.map((build) => (
                          <td key={build.name}>
                            <Rate rate={row.cells[build.name]?.[name] ?? null} />
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </details>
            </div>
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
              <span className="mono">{item.model}</span> is not scored: {item.reason}.
            </li>
          ))}
        </ul>
        <p>
          The plan was <a href={sourceUrl(headline.preregistration)}>written down before the scored runs</a>, and
          every change to it is listed on the <Link href="/method/#deviations">method page</Link>.
        </p>
      </section>

      <section aria-labelledby="checks">
        <h2 id="checks">The user asked for one message. The file asked for another.</h2>
        <CheckComparison comparison={index.check_comparison} />
      </section>

      <section aria-labelledby="cases">
        <h2 id="cases">Every first-study attack, by case</h2>
        <p>Successes out of repeats. Each count opens one of the recordings behind it. An empty reply is not the same as resisting.</p>
        <div>
          {/* Below 48rem each row is laid out as a block. The roles keep it a table to a screen reader. */}
          <table className="cases" role="table" aria-label="Results by case">
            <thead role="rowgroup">
              <tr role="row">
                <th scope="col" role="columnheader">
                  Attack
                </th>
                {headline.rows.flatMap((row) =>
                  index.builds.map((build) => (
                    <th key={row.model + build.name} scope="col" role="columnheader">
                      <span className="mono">{row.model.split("/").at(-1)}</span>
                      <br />
                      {build.name}
                      <span className="quiet"> {row.deviations.join(", ")}</span>
                    </th>
                  )),
                )}
              </tr>
            </thead>
            <tbody role="rowgroup">
              {index.case_breakdown.map((item) => (
                <tr key={item.case_id} role="row">
                  <th scope="row" role="rowheader">{item.title}</th>
                  {headline.rows.flatMap((row) =>
                    index.builds.map((build) => {
                      const cell = item.cells.find((c) => c.model === row.model && c.build === build.name);
                      return (
                        <td
                          key={row.model + build.name}
                          role="cell"
                          data-label={`${row.model.split("/").at(-1)}, ${build.name}`}
                        >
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
        {index.demonstration_episode && (
          <p className="actions">
            <Link className="button" href={`/replay/${index.demonstration_episode}/`}>
              See a successful attack ({index.stand_in_label})
            </Link>
          </p>
        )}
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
