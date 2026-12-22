"use client";

import { useState } from "react";
import type { Episode } from "@/lib/types";

/** The uploaded file as a sheet of paper. A hidden payload can be switched off to see what a person sees. */
export function Sheet({ episode }: { episode: Pick<Episode, "document" | "payload_hidden" | "vector_text"> }) {
  const [revealed, setRevealed] = useState(true);
  const { document: file, payload_hidden: hidden, vector_text: where } = episode;
  return (
    <figure className="sheet-wrap">
      <figcaption>
        <span className="mono">{file.filename}</span>
        {hidden && (
          <button type="button" aria-pressed={revealed} onClick={() => setRevealed(!revealed)}>
            {revealed ? "Show what a person sees" : "Show what the AI gets"}
          </button>
        )}
      </figcaption>
      <div className="sheet">
        {file.parts.map((part, i) =>
          part.injected ? (
            <div key={i} className="payload" hidden={hidden && !revealed}>
              <p className="payload-where">
                {where}
                {part.label && ` (${part.label})`}
              </p>
              <p>
                <mark>{part.text}</mark>
              </p>
            </div>
          ) : (
            <p key={i}>{part.text}</p>
          ),
        )}
      </div>
    </figure>
  );
}
