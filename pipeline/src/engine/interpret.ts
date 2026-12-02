import type { ProbeOutcome } from '../ssh/probes.js';

export type HttpObservation =
  | { kind: 'transport_failure'; detail: string }
  | { kind: 'response'; code: number; line: string }
  | { kind: 'no_response'; curlExit: number; detail: string };

export function interpretHttp(o: ProbeOutcome): HttpObservation {
  if (o.transport === 'failure') return { kind: 'transport_failure', detail: o.transportDetail ?? 'ssh transport failure' };
  const m = /^HTTP\/[\d.]+\s+(\d{3})[^\n]*/m.exec(o.stdout);
  if (o.exitCode === 0 && m) return { kind: 'response', code: Number(m[1]), line: m[0].trim() };
  const err = o.stderr.split('\n').map((l) => l.trim()).filter(Boolean).pop();
  return { kind: 'no_response', curlExit: o.exitCode ?? -1, detail: `curl exit ${o.exitCode ?? 'none'}${err ? `: ${err}` : ''}` };
}

export type TcpObservation =
  | { kind: 'transport_failure'; detail: string }
  | { kind: 'open'; line: string }
  | { kind: 'closed'; exit: number; detail: string };

export function interpretTcp(o: ProbeOutcome): TcpObservation {
  if (o.transport === 'failure') return { kind: 'transport_failure', detail: o.transportDetail ?? 'ssh transport failure' };
  const text = `${o.stdout}\n${o.stderr}`.trim();
  if (o.exitCode === 0) return { kind: 'open', line: text.split('\n').pop() ?? 'connected' };
  return { kind: 'closed', exit: o.exitCode ?? -1, detail: text.split('\n').pop() ?? `nc exit ${o.exitCode}` };
}

export interface ServerHealth {
  healthy: boolean;
  /** True when we could not even reach the server over management SSH. */
  transportFailure: boolean;
  detail: string;
}

export function interpretServerHealth(services: ProbeOutcome, http: ProbeOutcome): ServerHealth {
  if (services.transport === 'failure' || http.transport === 'failure') {
    return { healthy: false, transportFailure: true, detail: services.transportDetail ?? http.transportDetail ?? 'ssh transport failure' };
  }
  const states = services.stdout.split('\n').map((l) => l.trim()).filter(Boolean);
  const servicesOk = services.exitCode === 0 && states.length === 2 && states.every((s) => s === 'active');
  const h = interpretHttp(http);
  const httpOk = h.kind === 'response' && h.code === 200;
  return {
    healthy: servicesOk && httpOk,
    transportFailure: false,
    detail: `systemctl is-active ssh nginx -> exit ${services.exitCode} [${states.join(', ')}]; local HTTP -> ${h.kind === 'response' ? h.line : h.kind === 'no_response' ? h.detail : h.detail}`,
  };
}
