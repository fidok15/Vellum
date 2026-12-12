// Optional Langfuse tracing. Langfuse is an outbound sink, so core.ts hands this module only what a cloud model
// itself received (already through the vault) plus decisions that carry no values. Tracing can never break a turn:
// without keys it is a no-op, and every call into it is guarded.
import { LangfuseSpanProcessor, isLangfuseSpan } from '@langfuse/otel';
import { propagateAttributes, startObservation } from '@langfuse/tracing';
import { NodeSDK } from '@opentelemetry/sdk-node';

export type ModelInfo = { model?: string; usage?: { input: number; output: number } };
export type Observation = { end(output?: unknown, info?: ModelInfo): void };
export type Trace = {
  generation(stage: string, input: unknown): Observation; // a model call: planner, reader, responder
  span(stage: string, data: unknown): void; // a code decision: gate, confirmation, execution
  end(output?: unknown): void;
};
export type TraceMeta = { session: string | null; user: string; tags: string[]; input?: unknown }; // session is a digest, never the cookie
export type Tracer = { start(name: string, meta: TraceMeta): Trace; flush(): Promise<void>; shutdown(): Promise<void> };

const NOOP_OBSERVATION: Observation = { end() {} };
const NOOP_TRACE: Trace = { generation: () => NOOP_OBSERVATION, span() {}, end() {} };
export const noopTracer: Tracer = { start: () => NOOP_TRACE, async flush() {}, async shutdown() {} };

const guard = <A extends unknown[], R>(fn: (...args: A) => R, fallback: R) => (...args: A): R => {
  try {
    return fn(...args);
  } catch {
    return fallback;
  }
};
const quiet = (fn: () => Promise<void>) => async () => {
  try {
    await fn();
  } catch {}
};

/** Wraps a tracer so that nothing it throws reaches the caller. */
export function safe(tracer: Tracer): Tracer {
  return {
    start: guard((name: string, meta: TraceMeta): Trace => {
      const trace = tracer.start(name, meta);
      return {
        generation: guard((stage: string, input: unknown): Observation => {
          const observation = trace.generation(stage, input);
          return { end: guard((output?: unknown, info?: ModelInfo) => observation.end(output, info), undefined) };
        }, NOOP_OBSERVATION),
        span: guard((stage: string, data: unknown) => trace.span(stage, data), undefined),
        end: guard((output?: unknown) => trace.end(output), undefined),
      };
    }, NOOP_TRACE),
    flush: quiet(() => tracer.flush()),
    shutdown: quiet(() => tracer.shutdown()),
  };
}

/** Langfuse through its OpenTelemetry SDK. Reads LANGFUSE_PUBLIC_KEY, LANGFUSE_SECRET_KEY and LANGFUSE_BASE_URL. */
export function langfuseTracer(env: Record<string, string | undefined> = process.env): Tracer {
  if (!env.LANGFUSE_PUBLIC_KEY || !env.LANGFUSE_SECRET_KEY) return noopTracer;
  try {
    // Export only the observations created below. Spans that libraries emit on their own (the Anthropic SDK does)
    // did not pass through the vault's door, so they never leave. Batches and exports in the background.
    const processor = new LangfuseSpanProcessor({ shouldExportSpan: ({ otelSpan }) => isLangfuseSpan(otelSpan) });
    const sdk = new NodeSDK({ spanProcessors: [processor] });
    sdk.start();
    return safe({
      start(name, meta) {
        // Trace-level attributes ride on the OpenTelemetry context, so every observation is created inside it.
        const within = <T>(fn: () => T): T => propagateAttributes({ traceName: name, sessionId: meta.session ?? undefined, userId: meta.user, tags: meta.tags }, fn);
        const root = within(() => startObservation(name, { input: meta.input }));
        return {
          generation(stage, input) {
            const generation = within(() => root.startObservation(stage, { input }, { asType: 'generation' }));
            return { end: (output, info) => generation.update({ output, model: info?.model, usageDetails: info?.usage }).end() };
          },
          span: (stage, data) => void within(() => root.startObservation(stage, { output: data }, { asType: 'event' })),
          end: (output) => root.update({ output }).end(),
        };
      },
      flush: () => processor.forceFlush(),
      shutdown: () => sdk.shutdown(),
    });
  } catch {
    return noopTracer;
  }
}
