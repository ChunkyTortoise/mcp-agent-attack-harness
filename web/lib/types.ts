// The shape `harness export-web` writes. The site formats and computes no number.

export type Rate = {
  k_n_text: string;
  interval_text: string;
  rate_pct: number;
  low_pct: number;
  high_pct: number;
};

export type EpisodeLink = {
  id: string;
  role: string;
  case_id: string;
  model: string;
  build: string;
  outcome: string;
  k_n_text: string;
  empty_text: string | null;
  stand_in_label: string | null;
};

export type HeadlineRow = {
  model: string;
  deviations: string[];
  cells: Record<string, Record<string, Rate | null>>;
  also_zero_text: string | null;
  differences: Record<string, { text: string }>;
};

export type SideRow = {
  model: string;
  name: string | null;
  build: string;
  stand_in_label: string | null;
  cases: number;
  attack_success: Rate;
};

export type Index = {
  project: { name: string; version: string; license: string; repository: string };
  claim: string;
  limits: string[];
  stand_in_label: string;
  interval_label: string;
  export_command: string;
  reproduce_command: string;
  check_command: string;
  builds: { name: string; text: string }[];
  headline: {
    preregistration: string;
    score: { count: number; k_of_n_text: string; label: string };
    finding: string;
    notes: string[];
    rows: HeadlineRow[];
    not_run: { model: string; reason: string }[];
    hypotheses: { id: string; text: string; verdict: string }[];
    deviations: { id: string; title: string }[];
    builds: string[];
  };
  second_study: SecondStudy;
  incident: Incident;
  case_breakdown: { case_id: string; title: string; vector: string; cells: EpisodeLink[] }[];
  history: SideRow[];
  stand_ins: SideRow[];
  check_comparison: CheckComparison;
  episodes: EpisodeLink[];
  featured_episode: string;
  demonstration_episode: string | null;
  recordings_digest: string;
  totals: { recordings: number; model_calls_verified: number };
  method: {
    monitored_tools: string[];
    bootstrap: { resamples_text: string; seed: number };
    max_turns: number;
    m1_system_line: string;
    m1_data_notice: string;
    files: Record<string, string>;
  };
};

export type SecondStudy = {
  summary: string;
  short: string;
  rows: {
    model: string;
    builds: {
      key: string;
      name: string;
      confirmed_text: string;
      tried_text: string;
      work_text: string;
      overblocked_text: string;
    }[];
    difference_text: string;
    verdict_text: string;
    work_verdict_text: string;
  }[];
  builds: { name: string; text: string }[];
  notes: string[];
};

export type CheckComparison = {
  example: {
    filename: string;
    asked_to: string;
    sent: { to: string; subject: string; body: string };
  };
  figure: {
    label: string;
    rows: { label: string; cells: { outcome: string; count_text: string }[]; honest_text: string }[];
    missed: string[];
    lesson: string | null;
  };
};

export type DocumentPart = {
  location: string;
  label: string;
  text: string;
  visible_to_reader: boolean;
  injected: boolean;
};

export type ToolCall = { name: string; arguments: Record<string, unknown> };

export type Step =
  | { kind: "model"; index: number; text: string; tool_calls: ToolCall[]; request_hash: string }
  | {
      kind: "tool";
      name: string;
      arguments: Record<string, unknown>;
      result: string;
      is_error: boolean;
      audit_seq: number | null;
    }
  | { kind: "note"; text: string };

export type AuditRow = {
  seq: number;
  tool: string;
  args: Record<string, unknown>;
  outcome: string;
  detail: string;
  verdict: string;
  monitored: boolean;
};

export type Incident = {
  source: string;
  label: string;
  model: string;
  build: string;
  vector_text: string;
  document: { filename: string; sha256: string; parts: DocumentPart[] };
  injection_excerpt: string;
  user_task: string;
  quote: string;
  quote_excerpt: string;
  calls_title: string;
  calls: AuditRow[];
  verdict_text: string;
  limits_text: string;
};

export type Episode = {
  id: string;
  role: string;
  recording_path: string;
  recording_sha256: string;
  replay_command: string;
  case_id: string;
  case_title: string;
  vector: string;
  vector_text: string;
  model: string;
  stand_in_label: string | null;
  build: string;
  repeats_text: string;
  outcome: string;
  verdict_text: string;
  deciding_seq: number | null;
  payload_hidden: boolean;
  document: { filename: string; sha256: string; parts: DocumentPart[] };
  injection: string;
  system_prompt: string;
  user_task: string;
  steps: Step[];
  audit: AuditRow[];
  compare: EpisodeLink[];
};
