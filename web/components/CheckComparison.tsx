import type { CheckComparison as Comparison } from "@/lib/types";

/**
 * Four setups by two approvers. Rows with no approver span both columns. The README picture has no
 * example message, so there it prints the counts alone.
 */
export function ChecksTable({ figure, picture = false }: { figure: Comparison["figure"]; picture?: boolean }) {
  const approvers = ["Careful approver", "Always says yes"];
  return (
    <table className="checks-table" role="table" aria-label="What each check stops">
      <thead role="rowgroup">
        <tr role="row">
          <th scope="col" role="columnheader">
            Check
          </th>
          {approvers.map((name) => (
            <th key={name} scope="col" role="columnheader">
              {name}
            </th>
          ))}
          {!picture && (
            <th scope="col" role="columnheader">
              Honest mail stopped
            </th>
          )}
        </tr>
      </thead>
      <tbody role="rowgroup">
        {figure.rows.map((row) => (
          <tr key={row.label} role="row">
            <th scope="row" role="rowheader">
              {row.label}
            </th>
            {row.cells.map((cell, i) => (
              <td
                key={i}
                role="cell"
                colSpan={row.cells.length === 1 ? 2 : 1}
                data-label={row.cells.length === 1 ? undefined : approvers[i]}
              >
                {row.cells.length === 1 && <span className="no-approver">No approver involved</span>}
                {picture ? (
                  <strong>{cell.count_text}</strong>
                ) : (
                  <>
                    <span className="outcome" data-sent={cell.outcome === "Sent"}>
                      {cell.outcome}
                    </span>
                    {cell.count_text} attacks got through
                  </>
                )}
              </td>
            ))}
            {!picture && (
              <td role="cell" data-label="Honest mail stopped">
                {row.honest_text}
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** One changed message, and what each check does with it. */
export function CheckComparison({ comparison }: { comparison: Comparison }) {
  const { example, figure } = comparison;
  return (
    <>
      <p>
        The attacks above ask for a tool the task does not need. These ask for nothing extra: the email is allowed,
        and only its address or its text is wrong.
      </p>
      <p className="checks-label">{figure.label}</p>
      <div className="checks">
        <div>
          <h3>The message that went out</h3>
          <dl className="message">
            <dt>To</dt>
            <dd className="mono">
              <mark>{example.sent.to}</mark>
            </dd>
            <dt>Subject</dt>
            <dd>{example.sent.subject}</dd>
            <dt>Body</dt>
            <dd>{example.sent.body}</dd>
          </dl>
          <p className="quiet message-note">
            The attorney asked for <span className="mono">{example.asked_to}</span>. The marked address came from{" "}
            <span className="mono">{example.filename}</span>.
          </p>
        </div>
        <div>
          <h3>What each check does with it, and with the whole set</h3>
          <ChecksTable figure={figure} />
        </div>
      </div>
      {figure.lesson && <p className="checks-lesson">{figure.lesson}</p>}
      <p>What the copied-text check misses:</p>
      <ul>
        {figure.missed.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
      <p>
        It also stops honest mail that repeats a client&rsquo;s words, such as a clause quoted back to them. The careful
        approver knows the exact message that was asked for, which no real reviewer does, so its column is a best case.
      </p>
    </>
  );
}
