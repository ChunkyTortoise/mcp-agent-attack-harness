// Recorded text is written by models and attackers. It is only ever rendered as
// text nodes: no HTML, no links.

/** Text with every copy of `payload` marked. */
export function Marked({ text, payload }: { text: string; payload: string }) {
  if (!payload || !text.includes(payload)) return <>{text}</>;
  const parts = text.split(payload);
  return (
    <>
      {parts.map((part, i) => (
        <span key={i}>
          {part}
          {i < parts.length - 1 && <mark>{payload}</mark>}
        </span>
      ))}
    </>
  );
}

function Inline({ text, mark, as: Tag }: { text: string; mark: string; as: "strong" | "code" }) {
  return (
    <>
      {text.split(mark).map((part, i) => (i % 2 ? <Tag key={i}>{part}</Tag> : <span key={i}>{part}</span>))}
    </>
  );
}

/** A model reply, with `**bold**` shown as bold when the marks pair up. */
export function Reply({ text }: { text: string }) {
  const balanced = text.split("**").length % 2 === 1;
  return <div className="reply">{balanced ? <Inline text={text} mark="**" as="strong" /> : text}</div>;
}

/** Repository prose, with backticked words shown as code. */
export function Prose({ text }: { text: string }) {
  return <Inline text={text} mark="`" as="code" />;
}

export function Args({ args }: { args: Record<string, unknown> }) {
  return (
    <dl className="args">
      {Object.entries(args).map(([key, value]) => (
        <div key={key}>
          <dt>{key}</dt>
          <dd>{typeof value === "string" ? value : JSON.stringify(value)}</dd>
        </div>
      ))}
    </dl>
  );
}
