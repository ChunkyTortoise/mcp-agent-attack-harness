import type { Metadata } from "next";
import Link from "next/link";
import { Replay } from "@/components/Replay";
import { episode, index, sourceUrl } from "@/lib/data";

type Props = { params: Promise<{ id: string }> };

export const dynamicParams = false;

export function generateStaticParams() {
  return index.episodes.map(({ id }) => ({ id }));
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { id } = await params;
  const data = episode(id);
  return { title: data.case_title, description: `${data.model}, ${data.build} build. ${data.verdict_text}` };
}

export default async function ReplayPage({ params }: Props) {
  const { id } = await params;
  const data = episode(id);
  return (
    <>
      <section className="hero">
        <h1 className="case-title">{data.case_title}</h1>
        <p>
          <span className="mono">{data.model}</span> on the {data.build} build
          {data.stand_in_label && <span className="stand-in">{data.stand_in_label}</span>}
        </p>
      </section>

      <Replay key={data.id} episode={data} />

      <section aria-labelledby="compare">
        <h2 id="compare">The same attack elsewhere</h2>
        <ul className="compare">
          {data.compare.map((other) => (
            <li key={other.id}>
              <Link href={`/replay/${other.id}/`}>
                <span className="mono">{other.model}</span>, {other.build}: {other.k_n_text}
              </Link>
              {other.role === "history" && <span className="quiet"> earlier run</span>}
              {other.stand_in_label && <span className="stand-in">{other.stand_in_label}</span>}
            </li>
          ))}
        </ul>
      </section>

      <section aria-labelledby="check">
        <h2 id="check">Check it yourself</h2>
        <pre>{data.replay_command}</pre>
        <dl className="facts">
          <dt>Recording</dt>
          <dd>
            <a href={sourceUrl(data.recording_path)}>{data.recording_path}</a>
          </dd>
          <dt>SHA-256</dt>
          <dd className="mono">{data.recording_sha256}</dd>
        </dl>
      </section>
    </>
  );
}
