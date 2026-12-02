import { AdapterError, type FirewallAdapter } from './types.js';
import { matchingStates, parseEndpoint, type FlowSpec } from './rules.js';

export interface StateRemovalResult {
  initialMatching: number;
  deleted: number;
  remaining: number;
  deletedIdentities: string[];
  rounds: number;
}

/**
 * Targeted state removal for exactly one TCP flow (src IP -> dst IP:port).
 * - lists fresh states before every delete (ids shift);
 * - checks the identity echoed by the API when it is present;
 * - re-queries until zero matching states remain, within bounded rounds;
 * - never performs a global state reset and never touches non-matching (e.g. SSH) states.
 */
export async function removeMatchingStates(
  adapter: FirewallAdapter,
  flow: FlowSpec,
  opts: { maxRounds?: number; settleMs?: number; sleep?: (ms: number) => Promise<void>; log?: (line: string) => void } = {},
): Promise<StateRemovalResult> {
  const maxRounds = opts.maxRounds ?? 25;
  const settleMs = opts.settleMs ?? 400;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const log = opts.log ?? (() => undefined);

  const first = matchingStates(await adapter.listStates(), flow);
  const result: StateRemovalResult = { initialMatching: first.length, deleted: 0, remaining: first.length, deletedIdentities: [], rounds: 0 };
  let previousCount = first.length;
  const hardLimit = first.length + 5;

  for (let round = 1; round <= maxRounds; round++) {
    result.rounds = round;
    const states = await adapter.listStates(); // refresh immediately before each delete
    const matches = matchingStates(states, flow);
    result.remaining = matches.length;
    if (matches.length === 0) return result;
    if (matches.length > previousCount) {
      throw new AdapterError('verification', `Matching state count is ${matches.length} but at most ${previousCount} was expected after the previous delete; stopping (unexpected change or delete not effective)`);
    }
    if (result.deleted >= hardLimit) {
      throw new AdapterError('verification', `Deleted ${result.deleted} states, more than the ${hardLimit - 5} initially matched; stopping`);
    }
    const target = matches[0]!;
    const echoed = await adapter.deleteState(target.id);
    if (echoed.echoedSource !== null || echoed.echoedDestination !== null) {
      const s = echoed.echoedSource ? parseEndpoint(echoed.echoedSource) : null;
      const d = echoed.echoedDestination ? parseEndpoint(echoed.echoedDestination) : null;
      if ((s && s.ip !== flow.srcIp) || (d && (d.ip !== flow.dstIp || d.port !== flow.dstPort))) {
        throw new AdapterError('identity', `State delete (id ${target.id}) echoed an unexpected identity (${echoed.echoedSource} -> ${echoed.echoedDestination}); stopping`);
      }
    }
    result.deleted++;
    result.deletedIdentities.push(`${target.source} -> ${target.destination}`);
    log(`deleted state ${target.source} -> ${target.destination}`);
    previousCount = matches.length - 1;
    await sleep(settleMs);
  }

  const final = matchingStates(await adapter.listStates(), flow);
  result.remaining = final.length;
  if (final.length > 0) throw new AdapterError('verification', `${final.length} matching state(s) remain after ${maxRounds} rounds`);
  return result;
}
