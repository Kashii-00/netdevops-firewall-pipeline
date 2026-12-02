/** Lowest-level IPv4/CIDR/port helpers. Pure functions, no I/O. */

export function parseIPv4(input: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(input);
  if (!m) return null;
  let n = 0;
  for (let i = 1; i <= 4; i++) {
    const part = m[i] as string;
    if (part.length > 1 && part.startsWith('0')) return null; // ambiguous octal-looking input
    const v = Number(part);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

export function formatIPv4(n: number): string {
  return [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join('.');
}

export interface Cidr {
  network: number;
  prefix: number;
  broadcast: number;
  /** The address as typed (may have host bits set). */
  address: number;
  hostBitsSet: boolean;
}

export function parseCidr(input: string): Cidr | null {
  const m = /^([0-9.]+)(?:\/(\d{1,2}))?$/.exec(input.trim());
  if (!m) return null;
  const address = parseIPv4(m[1] as string);
  if (address === null) return null;
  const prefix = m[2] === undefined ? 32 : Number(m[2]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const size = 2 ** (32 - prefix);
  const network = Math.floor(address / size) * size;
  return { network, prefix, broadcast: network + size - 1, address, hostBitsSet: network !== address };
}

export function cidrToString(c: Cidr): string {
  return `${formatIPv4(c.network)}/${c.prefix}`;
}

export function cidrContains(outer: Cidr, inner: Cidr): boolean {
  return inner.network >= outer.network && inner.broadcast <= outer.broadcast;
}

export function cidrOverlaps(a: Cidr, b: Cidr): boolean {
  return a.network <= b.broadcast && b.network <= a.broadcast;
}

export function isPrivateIPv4(n: number): boolean {
  return (
    (n >= 167772160 && n <= 184549375) || // 10.0.0.0/8
    (n >= 2886729728 && n <= 2887778303) || // 172.16.0.0/12
    (n >= 3232235520 && n <= 3232301055) // 192.168.0.0/16
  );
}

export type PortRange = { from: number; to: number };

/** Returns 'any' for null/empty/any, a range for valid input, or null when malformed. */
export function parsePortSpec(spec: string | null | undefined): PortRange | 'any' | null {
  if (spec === null || spec === undefined) return 'any';
  const s = spec.trim().toLowerCase();
  if (s === '' || s === 'any') return 'any';
  const m = /^(\d{1,5})(?:[-:](\d{1,5}))?$/.exec(s);
  if (!m) return null;
  const from = Number(m[1]);
  const to = m[2] === undefined ? from : Number(m[2]);
  if (from < 1 || to > 65535 || from > to) return null;
  return { from, to };
}

export function portSpecToString(p: PortRange | 'any'): string {
  if (p === 'any') return 'any';
  return p.from === p.to ? String(p.from) : `${p.from}-${p.to}`;
}

export function portsOverlap(a: PortRange | 'any', b: PortRange | 'any'): boolean {
  if (a === 'any' || b === 'any') return true;
  return a.from <= b.to && b.from <= a.to;
}

/** Normalises a pfSense address token ("10.10.10.10", "10.10.10.0/24", "any", alias) for comparisons. */
export function normalizeAddressToken(token: string | null | undefined): string {
  const t = (token ?? '').trim();
  if (t === '') return 'any';
  const c = parseCidr(t);
  if (c) return cidrToString(c);
  return t.toLowerCase();
}
