/**
 * Sample provenance — which store a sample line came from, and whether a model
 * wrote it. The record golden evidence needs (`sampleTier`, `syntheticCount`,
 * docs/specs/golden-trust.md R1) and that nothing used to carry past the sample
 * resolver: by the time a build saved a golden, a 100 over two AI-extended lines
 * and a 100 over twenty vendor lines looked identical.
 *
 * Events are marked where they are MADE — a store read (`fetchReferenceSample`),
 * request-time extension (`extendThinSample`) and AI generation — and found again
 * by CONTENT (`provenanceKey`) where a golden is saved, however the build
 * re-formatted them. Every site that can create a synthetic line marks it,
 * so the count is authoritative for this JS context. What this module cannot see
 * (a line it was never shown) it reports as UNKNOWN, never as clean: the trust
 * rules refuse an unknown tier rather than guess one (R1).
 *
 * In-memory and per context by design: a sample's provenance only matters for the
 * build that resolved it, and nothing here is persisted.
 */
import type { SampleTier } from './golden-trust';

/**
 * Registrations are kept as BATCHES (one store read, one extension, one
 * generation), newest last, bounded. A batch holds each event's content key.
 */
const MAX_BATCHES = 400;
interface Batch { tier: SampleTier | null; events: { key: string; synthetic: boolean }[] }
const batches: Batch[] = [];

/**
 * Content identity of an event, immune to how a build re-formats it: the wizard
 * and batch flatten multi-line JSON to one line, strip a quoted line's outer
 * quotes (`flattenEventsToLines`) and re-break Windows XML on `<Event`
 * (`repairXmlEventBreaking`) — so a registry keyed on exact lines missed every
 * multi-line or quoted sample, and an AI line that flattened differently went
 * uncounted. Whitespace, quotes and backslashes carry no identity here.
 */
export function provenanceKey(text: unknown): string {
  return String(text ?? '').replace(/[\s"'\\]+/g, '');
}
/** Shorter keys could match inside an unrelated event by accident. */
const MIN_KEY = 12;

function remember(batch: Batch): void {
  if (!batch.events.length) return;
  batches.push(batch);
  if (batches.length > MAX_BATCHES) batches.shift();
}

function toEvents(sample: string | readonly unknown[] | null | undefined): string[] {
  if (sample == null) return [];
  const list = typeof sample === 'string' ? sample.split('\n') : sample.map(e => (typeof e === 'string' ? e : JSON.stringify(e)));
  return list.map(l => String(l)).filter(l => l.trim());
}

/**
 * Ladder tier of a reference-store response, by the `pack` label each store
 * stamps on what it returns (scripts/reference-api.mjs, src/bundled-data.ts,
 * src/samples-pool.ts). A catalog sample is labelled with the Cribl pack it ships
 * in — real vendor events — so any other label is `vendor`.
 */
export function tierOfStorePack(pack: string | null | undefined, synthetic?: boolean): SampleTier {
  if (synthetic) return 'ai';
  switch (pack) {
    case 'fallback': return 'curated';
    case 'source-samples': return 'vendor';
    case 'vendor-samples': return 'pool';
    case 'sanitised-samples': return 'sanitised';
    case 'ai-samples': return 'ai';
    default: return 'vendor';
  }
}

/**
 * A sample read from the stores. `syntheticTail` = lines request-time extension
 * appended (they always follow the real ones, `extendThinSample`).
 */
export function recordStoreSample(events: readonly unknown[] | string, pack: string | null | undefined, opts: { synthetic?: boolean; syntheticTail?: number } = {}): void {
  const list = toEvents(events);
  const tail = Math.max(0, Math.min(list.length, opts.syntheticTail || 0));
  remember({
    tier: tierOfStorePack(pack, opts.synthetic),
    events: list.map((e, i) => ({ key: provenanceKey(e), synthetic: !!opts.synthetic || i >= list.length - tail }))
      .filter(e => e.key.length >= MIN_KEY),
  });
}

/** Lines a model wrote — generated samples and extension lines. */
export function recordSyntheticLines(events: readonly unknown[] | string): void {
  remember({ tier: null, events: toEvents(events).map(e => ({ key: provenanceKey(e), synthetic: true })).filter(e => e.key.length >= MIN_KEY) });
}

/**
 * The tier a build's own context implies, for a sample this module was not shown
 * (the user's upload/paste/capture never passes a store). Batch vocabulary
 * (`PreflightSampleTier`) and the wizard's `SourceMode` both map; anything that
 * names a cache rather than a source (`preflight`, `reference`) maps to nothing.
 */
export function tierFromBuildContext(ctx: { sampleTier?: string | null; sourceMode?: string | null } = {}): SampleTier | null {
  switch (ctx.sampleTier) {
    case 'uploaded': case 'user': return 'user';
    case 'ai-generated': case 'ai': return 'ai';
    case 'bundled': case 'vendor': return 'vendor';
    case 'curated': case 'pool': case 'sanitised': return ctx.sampleTier;
    default: break;
  }
  switch (ctx.sourceMode) {
    case 'upload': case 'paste': case 'live-capture': case 'existing': return 'user';
    default: return null;
  }
}

export interface SampleProvenance {
  /** null = not determinable here; the trust rules refuse it (never guessed). */
  sampleTier: SampleTier | null;
  /** null = unknown; only reported as a number when the tier is known. */
  syntheticCount: number | null;
}

/**
 * Provenance of the sample a golden was measured on. The registry outranks the
 * context: a "reference" sample is told apart here as curated vs vendor vs pool,
 * and an uploaded sample that was extended carries its extension count.
 */
export function describeSampleProvenance(sample: string | readonly unknown[] | null | undefined, ctx: { sampleTier?: string | null; sourceMode?: string | null } = {}): SampleProvenance {
  const events = toEvents(sample);
  if (!events.length) return { sampleTier: null, syntheticCount: null };
  // Containment over the whole sample, not line equality: an event the build
  // re-formatted (or split across lines) is still found.
  const whole = provenanceKey(events.join(''));
  const synthetic = new Set<string>();
  const real = new Map<string, SampleTier>();
  for (const b of batches) {
    for (const e of b.events) {
      if (!whole.includes(e.key)) continue;
      if (e.synthetic) synthetic.add(e.key);
      else if (b.tier) real.set(e.key, b.tier);
    }
  }
  for (const k of synthetic) real.delete(k);
  const tally = new Map<SampleTier, number>();
  for (const t of real.values()) tally.set(t, (tally.get(t) || 0) + 1);
  const registered = [...tally.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;
  const tier = registered ?? tierFromBuildContext(ctx) ?? (synthetic.size && !real.size ? 'ai' : null);
  return { sampleTier: tier, syntheticCount: tier ? synthetic.size : null };
}

// ---------------------------------------------------------------------------
// destination_test — a destination's own test cases riding along in a sample.
//
// A custom NG-SIEM parser ships test cases (raw lines + expected fields). They
// are appended to the pack's sample so Score and Batch check also run against
// them, but they are the DESTINATION's examples, never real vendor lines: no
// golden may count them as evidence, and nothing may publish them to the samples
// pool. Unlike the registry above, this mark must survive a process boundary
// (the pack sample is stored in Cribl and read back by the validator; the pool
// publisher is its own CLI), so it is carried ON the event itself, as the
// `__provenance` field of the stored sample event — and recognised again from a
// serialised line of such an event. Recognition is by data, never by memory.
// ---------------------------------------------------------------------------

/** The provenance kind of a destination's own test-case line. */
export const DESTINATION_TEST_PROVENANCE = 'destination_test' as const;
/** Where a sample event came from: the source itself, or a destination's test case. */
export type SampleEventProvenance = 'sample' | typeof DESTINATION_TEST_PROVENANCE;
/** The event field that carries the mark (an internal `__` field: never output). */
export const PROVENANCE_FIELD = '__provenance' as const;
/** At most this many test cases ride along — they must not swamp the real sample. */
export const MAX_DESTINATION_TEST_EVENTS = 8;

export interface DestinationTestEvent { _raw: string; _time: number; __provenance: typeof DESTINATION_TEST_PROVENANCE }

/** A test-case line as a sample event, marked `destination_test`. Blank, duplicate and over-cap lines are dropped. */
export function destinationTestEvents(raws: readonly unknown[] | null | undefined, nowSec: number = Date.now() / 1000): DestinationTestEvent[] {
  const seen = new Set<string>();
  const out: DestinationTestEvent[] = [];
  for (const r of raws || []) {
    const raw = typeof r === 'string' ? r.trim() : '';
    if (!raw || seen.has(raw)) continue;
    seen.add(raw);
    out.push({ _raw: raw, _time: nowSec, [PROVENANCE_FIELD]: DESTINATION_TEST_PROVENANCE });
    if (out.length >= MAX_DESTINATION_TEST_EVENTS) break;
  }
  return out;
}

/** The provenance of one sample event, read from the event (or its serialised line). */
export function sampleEventProvenance(evt: unknown): SampleEventProvenance {
  let rec: unknown = evt;
  if (typeof evt === 'string') {
    if (!evt.includes(DESTINATION_TEST_PROVENANCE)) return 'sample';
    const s = evt.trim();
    if (!s.startsWith('{')) return 'sample';
    try { rec = JSON.parse(s); } catch { return 'sample'; }
  }
  return rec && typeof rec === 'object' && (rec as Record<string, unknown>)[PROVENANCE_FIELD] === DESTINATION_TEST_PROVENANCE
    ? DESTINATION_TEST_PROVENANCE : 'sample';
}

/** True for a destination_test event — never a real vendor line. */
export function isDestinationTestEvent(evt: unknown): boolean {
  return sampleEventProvenance(evt) === DESTINATION_TEST_PROVENANCE;
}

/** The events with every destination_test event removed (what may be persisted as, or published as, real lines). */
export function withoutDestinationTestEvents<T>(events: readonly T[] | null | undefined): T[] {
  return (events || []).filter(e => !isDestinationTestEvent(e));
}

/** The sample's own events followed by the parser's test cases, marked `destination_test`. */
export function appendDestinationTestEvents<T>(sample: readonly T[], raws: readonly unknown[] | null | undefined, nowSec?: number): (T | DestinationTestEvent)[] {
  const own = new Set(sample.map(e => (typeof e === 'string' ? e : (e as { _raw?: unknown })?._raw)).filter(r => typeof r === 'string').map(r => String(r).trim()));
  // A test line identical to a real sample line is already measured, as a real line.
  return [...sample, ...destinationTestEvents((raws || []).filter(r => typeof r !== 'string' || !own.has(r.trim())), nowSec)];
}

/**
 * The `_raw` lines a scorer reads from a stored sample: the first `cap` real
 * events plus every destination_test event (so a cap on the real sample never
 * cuts the test cases off), and how many of them are destination tests.
 */
const rawOf = (e: unknown): string => (e && typeof e === 'object' && (e as { _raw?: unknown })._raw != null
  ? String((e as { _raw: unknown })._raw) : (typeof e === 'string' ? e : JSON.stringify(e)));

export function scoringSampleRaws(events: readonly unknown[] | null | undefined, cap = 8): { raws: string[]; destinationTestCount: number } {
  const list = events || [];
  const real = list.filter(e => !isDestinationTestEvent(e)).slice(0, cap).map(rawOf).filter(Boolean);
  const tests = list.filter(isDestinationTestEvent).slice(0, MAX_DESTINATION_TEST_EVENTS).map(rawOf).filter(Boolean);
  return { raws: [...real, ...tests], destinationTestCount: tests.length };
}

/**
 * What an AI validator may be shown: the real sample events and the outputs THEY produced. Never a
 * destination_test line (a customer's parser test case, spec 298 Privacy: "test strings never go
 * into AI prompts") and never the output a test line produced. Outputs are dropped by position when
 * the preview returned one event per stored event, and by `_raw` in every case (a passthrough or
 * raw-fidelity pipeline carries the test line in `_raw`). Deterministic scoring keeps using
 * scoringSampleRaws, which does include the test cases.
 */
export function aiValidationView<O>(
  events: readonly unknown[] | null | undefined, outputs: readonly O[] | null | undefined, cap = 8,
): { inputs: string[]; outputs: O[] } {
  const list = events || [];
  const outs = outputs || [];
  const testRaws = new Set(list.filter(isDestinationTestEvent).map(e => rawOf(e).trim()));
  const inputs = list.filter(e => !isDestinationTestEvent(e)).map(rawOf).filter(Boolean).slice(0, cap);
  const byPosition = outs.length === list.length ? outs.filter((_, i) => !isDestinationTestEvent(list[i])) : [...outs];
  const safe = byPosition.filter(o => !testRaws.has(String((o as { _raw?: unknown } | null)?._raw ?? '').trim()));
  return { inputs, outputs: safe.slice(0, cap) };
}

/** Test seam: forget everything. */
export function resetSampleProvenance(): void {
  batches.length = 0;
}
