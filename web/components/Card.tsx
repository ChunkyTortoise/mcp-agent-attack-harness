import { index } from "@/lib/data";

/** The second study's main comparison, one block per model: no defense, then both defenses. */
export function StudyRows() {
  return index.second_study.rows.map((row) => (
    <section key={row.model} className="card-model" data-model={row.model}>
      <h2>{row.name}</h2>
      <dl>
        {row.builds
          .filter((build) => build.key === "none" || build.key === "both")
          .map((build) => (
            <div key={build.key} data-build={build.key}>
              <dt>{build.name}</dt>
              <dd>{build.confirmed_text}</dd>
            </div>
          ))}
      </dl>
      <p>Difference (95% range): {row.difference_text}</p>
      <p className="card-verdict">{row.verdict_text}</p>
    </section>
  ));
}
