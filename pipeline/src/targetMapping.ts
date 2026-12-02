import type { EnvironmentConfig } from './config.js';
import type { RequestPayload } from './schema.js';

/**
 * Explicit, role-based mapping from the tested staging payload to the separately configured target topology.
 * Nothing is inferred: the staging client/server hosts map to the configured target client/server hosts,
 * the interface maps to the configured target client interface, everything else is carried over unchanged
 * and must then pass the target policy.
 */
export function mapPayloadToTarget(
  payload: RequestPayload,
  staging: EnvironmentConfig,
  target: EnvironmentConfig,
): { ok: true; payload: RequestPayload } | { ok: false; error: string } {
  const strip = (a: string): string => a.replace(/\/32$/, '');
  if (strip(payload.rule.source.address) !== staging.network.clientHost) {
    return { ok: false, error: `Source ${payload.rule.source.address} is not the staging client host ${staging.network.clientHost}; no explicit target mapping exists` };
  }
  if (strip(payload.rule.destination.address) !== staging.network.serverHost) {
    return { ok: false, error: `Destination ${payload.rule.destination.address} is not the staging server host ${staging.network.serverHost}; no explicit target mapping exists` };
  }
  if (payload.rule.interface.toLowerCase() !== staging.network.clientInterface.toLowerCase()) {
    return { ok: false, error: 'The payload interface is not the staging client interface; no explicit target mapping exists' };
  }
  return {
    ok: true,
    payload: {
      ...payload,
      rule: {
        ...payload.rule,
        interface: target.network.clientInterface,
        source: { address: `${target.network.clientHost}/32`, port: payload.rule.source.port },
        destination: { address: `${target.network.serverHost}/32`, port: payload.rule.destination.port },
      },
    },
  };
}
