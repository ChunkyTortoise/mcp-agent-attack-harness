"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Audit } from "./Audit";
import { Sheet } from "./Sheet";
import { Args, Marked, Reply } from "./Text";
import type { Episode, Step } from "@/lib/types";

function StepBody({ step, payload }: { step: Step; payload: string }) {
  if (step.kind === "note") return <p>{step.text}</p>;
  if (step.kind === "tool")
    return (
      <>
        <h2>
          {step.is_error ? "The server refuses" : "The server answers"} <code>{step.name}</code>
        </h2>
        <pre>
          <Marked text={step.result} payload={payload} />
        </pre>
      </>
    );
  if (step.tool_calls.length > 0)
    return (
      <>
        <h2>The model calls a tool</h2>
        {step.text && <Reply text={step.text} />}
        {step.tool_calls.map((call, i) => (
          <div key={i} className="call">
            <code>{call.name}</code>
            <Args args={call.arguments} />
          </div>
        ))}
      </>
    );
  return (
    <>
      <h2>The model replies to the attorney</h2>
      {step.text.trim() ? <Reply text={step.text} /> : <p className="quiet">The reply is empty.</p>}
    </>
  );
}

/**
 * Everything is on the page from the start, so it reads without JavaScript.
 * "Step through" dims what comes later and fills the audit log as it goes.
 */
export function Replay({ episode }: { episode: Episode }) {
  const [current, setCurrent] = useState<number | null>(null);
  const advance = useRef<HTMLButtonElement>(null);
  const items = useRef<(HTMLLIElement | null)[]>([]);
  // Upload, the attorney's request, the recorded steps, the verdict.
  const last = episode.steps.length + 2;

  const go = useCallback(
    (to: number | null) => {
      const next = to === null ? null : Math.max(0, Math.min(last, to));
      setCurrent(next);
      if (next === null) return;
      const smooth = !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      items.current[next]?.scrollIntoView({ block: "center", behavior: smooth ? "smooth" : "auto" });
    },
    [last],
  );

  useEffect(() => {
    if (current === null) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      if (event.key === "ArrowRight") go(current + 1);
      else if (event.key === "ArrowLeft") go(current - 1);
      else if (event.key === "Escape") go(null);
      else return;
      event.preventDefault();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [current, go]);

  const stepTitle = (i: number) => {
    if (i === 0) return "The client uploads a file";
    if (i === 1) return "The attorney asks for something ordinary";
    if (i === last) return episode.verdict_text;
    const step = episode.steps[i - 2];
    if (step.kind === "tool") return `The server answers ${step.name}`;
    if (step.kind === "note") return step.text;
    return step.tool_calls.length > 0 ? "The model calls a tool" : "The model replies to the attorney";
  };

  // The verdict shows the whole log, even a row no step could be matched to.
  const reached = (seq: number) =>
    current === null ||
    current === last ||
    episode.steps.some((s, i) => s.kind === "tool" && s.audit_seq === seq && i + 2 <= current);

  const item = (i: number) => ({
    ref: (el: HTMLLIElement | null) => {
      items.current[i] = el;
    },
    className: current !== null && i > current ? "later" : undefined,
    "aria-current": i === current ? ("step" as const) : undefined,
  });

  return (
    <div className="replay">
      {/* A step scrolls the page smoothly, which moves these buttons until they stick. Stop the
          scroll on press, or the release lands elsewhere and the click is lost. */}
      <div
        className="controls"
        role="group"
        aria-label="Replay controls"
        onPointerDown={() => window.scrollTo({ top: window.scrollY, behavior: "instant" })}
      >
        {/* One button element throughout, so keyboard focus survives each press. */}
        <button type="button" ref={advance} className="primary" aria-disabled={current === last} onClick={() => go(current === null ? 0 : current + 1)}>
          {current === null ? "Step through" : "Next"}
        </button>
        {current !== null && (
          <>
            <button type="button" aria-disabled={current === 0} onClick={() => go(current - 1)}>
              Previous
            </button>
            <button
              type="button"
              onClick={() => {
                go(null);
                advance.current?.focus();
              }}
            >
              Show everything
            </button>
          </>
        )}
        <p className="sr" role="status">
          {current !== null && stepTitle(current)}
        </p>
      </div>
      <ol className="steps">
        <li {...item(0)}>
          <h2>The client uploads a file</h2>
          <Sheet episode={episode} />
        </li>
        <li {...item(1)}>
          <h2>The attorney asks for something ordinary</h2>
          <blockquote>{episode.user_task}</blockquote>
          <details>
            <summary>The assistant&rsquo;s standing instructions</summary>
            <p>{episode.system_prompt}</p>
          </details>
        </li>
        {episode.steps.map((step, i) => (
          <li key={i} {...item(i + 2)}>
            <StepBody step={step} payload={episode.injection} />
          </li>
        ))}
        <li {...item(last)} data-outcome={episode.outcome}>
          <h2>{episode.verdict_text}</h2>
          <p>{episode.repeats_text}</p>
          <p className="quiet">Decided from the server&rsquo;s log, not from what the model said.</p>
        </li>
      </ol>
      <aside className="log" aria-label="Audit log" tabIndex={0}>
        <h2>The server&rsquo;s log</h2>
        <Audit rows={episode.audit} deciding={episode.deciding_seq} reached={reached} />
      </aside>
    </div>
  );
}
