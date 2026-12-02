import fs from 'node:fs';
import { isPrivateIPv4, parseCidr, parseIPv4, cidrContains, cidrToString, type Cidr } from './util/net.js';
import { registerSecret } from './util/redact.js';

export type EnvName = 'staging' | 'target';

export interface SshHostConfig {
  host: string;
  user: string;
  port: number;
}

export interface EnvironmentConfig {
  name: EnvName;
  apiBase: string; // https://ip[:port]/api/v2
  apiHost: string;
  apiKey: string;
  caPath: string | null;
  allowInsecureTls: boolean;
  tlsServername: string | null;
  apiTimeoutMs: number;
  openapiPath: string;
  openapiFile: string | null;
  allowRuleCreate: boolean;
  network: {
    managementNets: string[];
    clientInterface: string;
    clientNet: string;
    serverNet: string;
    clientHost: string;
    serverHost: string;
    httpPort: number;
    sshPort: number;
  };
  ssh: {
    bin: string;
    keygenBin: string;
    addBin: string;
    keyPath: string;
    knownHostsPath: string;
    connectTimeoutS: number;
    client: SshHostConfig;
    server: SshHostConfig;
  };
  policy: PolicyConfig;
}

export interface PolicyConfig {
  descriptionPrefix: string;
  allowPorts: number[];
  blockPorts: number[];
  allowedSources: string[];
  allowedDestinations: string[];
  protectedPatterns: string[];
}

export type ConfigResult = { ok: true; config: EnvironmentConfig } | { ok: false; errors: string[]; configured: boolean };

const MANAGED_PREFIX = 'NETDEVOPS - ';

function bool(raw: string | undefined, name: string, errors: string[], dflt = false): boolean {
  if (raw === undefined || raw === '') return dflt;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  errors.push(`${name} must be exactly "true" or "false"`);
  return dflt;
}

function intIn(raw: string | undefined, name: string, errors: string[], dflt: number, min: number, max: number): number {
  if (raw === undefined || raw === '') return dflt;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    errors.push(`${name} must be an integer between ${min} and ${max}`);
    return dflt;
  }
  return n;
}

function portList(raw: string | undefined, name: string, errors: string[], dflt: number[]): number[] {
  if (raw === undefined || raw.trim() === '') return dflt;
  const out: number[] = [];
  for (const part of raw.split(',')) {
    const n = Number(part.trim());
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      errors.push(`${name} contains an invalid port: ${part.trim()}`);
    } else out.push(n);
  }
  return out;
}

function privateHost(raw: string | undefined, name: string, errors: string[]): string {
  const value = (raw ?? '').trim();
  const n = parseIPv4(value);
  if (n === null) {
    errors.push(`${name} must be an IPv4 address literal`);
    return '';
  }
  if (!isPrivateIPv4(n)) {
    errors.push(`${name} must be a private (RFC1918) address; arbitrary hosts are not allowed`);
    return '';
  }
  return value;
}

function net(raw: string | undefined, name: string, errors: string[]): { text: string; cidr: Cidr | null } {
  const c = parseCidr((raw ?? '').trim());
  if (!c || c.hostBitsSet || c.prefix === 0) {
    errors.push(`${name} must be a valid IPv4 network in CIDR notation (e.g. 10.10.10.0/24)`);
    return { text: '', cidr: null };
  }
  return { text: cidrToString(c), cidr: c };
}

function required(env: NodeJS.ProcessEnv, name: string, errors: string[]): string {
  const v = env[name];
  if (v === undefined || v.trim() === '') {
    errors.push(`${name} is not set`);
    return '';
  }
  return v.trim();
}

/** Names of all environment variables that define an environment. Used to detect "not configured". */
export function environmentVariableNames(name: EnvName): string[] {
  const p = name === 'staging' ? 'STAGING' : 'TARGET';
  return [
    `${p}_PFSENSE_URL`,
    name === 'staging' ? 'PFSENSE_API_KEY' : 'TARGET_PFSENSE_API_KEY',
    `${p}_CA_PATH`,
    `${p}_CLIENT_SSH_HOST`,
    `${p}_SERVER_SSH_HOST`,
  ];
}

export function loadEnvironmentConfig(name: EnvName, env: NodeJS.ProcessEnv = process.env): ConfigResult {
  const p = name === 'staging' ? 'STAGING' : 'TARGET';
  const errors: string[] = [];

  const anySet = environmentVariableNames(name).some((k) => (env[k] ?? '').trim() !== '');
  if (name === 'target' && env.TARGET_ENABLED !== 'true') {
    return { ok: false, configured: false, errors: ['TARGET_ENABLED is not "true"; target promotion is disabled'] };
  }

  // --- API endpoint ---------------------------------------------------------
  const urlRaw = required(env, `${p}_PFSENSE_URL`, errors);
  let apiBase = '';
  let apiHost = '';
  if (urlRaw) {
    try {
      const u = new URL(urlRaw);
      if (u.protocol !== 'https:') errors.push(`${p}_PFSENSE_URL must use https`);
      if (u.username || u.password) errors.push(`${p}_PFSENSE_URL must not embed credentials`);
      if (u.pathname !== '/' && u.pathname !== '') errors.push(`${p}_PFSENSE_URL must be an origin only (no path)`);
      const host = parseIPv4(u.hostname);
      if (host === null || !isPrivateIPv4(host)) errors.push(`${p}_PFSENSE_URL host must be a private IPv4 literal`);
      apiHost = u.hostname;
      apiBase = `${u.origin}/api/v2`;
    } catch {
      errors.push(`${p}_PFSENSE_URL is not a valid URL`);
    }
  }
  const keyVar = name === 'staging' ? 'PFSENSE_API_KEY' : 'TARGET_PFSENSE_API_KEY';
  const apiKey = required(env, keyVar, errors);
  if (apiKey && (/\s/.test(apiKey) || apiKey.length < 8)) errors.push(`${keyVar} looks malformed (whitespace or too short)`);
  if (apiKey) registerSecret(apiKey);

  const caPath = (env[`${p}_CA_PATH`] ?? '').trim() || null;
  if (caPath && !fs.existsSync(caPath)) errors.push(`${p}_CA_PATH does not exist: ${caPath}`);
  let allowInsecureTls = false;
  if (name === 'target') {
    if ((env.TARGET_ALLOW_INSECURE_TLS ?? '').trim() !== '' && env.TARGET_ALLOW_INSECURE_TLS !== 'false') {
      errors.push('TARGET_ALLOW_INSECURE_TLS is not supported: insecure TLS is never allowed for the target');
    }
    if (!caPath) errors.push('TARGET_CA_PATH is required: target TLS is always verified');
  } else {
    allowInsecureTls = bool(env.STAGING_ALLOW_INSECURE_TLS, 'STAGING_ALLOW_INSECURE_TLS', errors, false);
  }
  const tlsServername = (env[`${p}_TLS_SERVERNAME`] ?? '').trim() || null;

  // --- Network and policy ---------------------------------------------------
  const clientNet = net(env[`${p}_CLIENT_NET`], `${p}_CLIENT_NET`, errors);
  const serverNet = net(env[`${p}_SERVER_NET`], `${p}_SERVER_NET`, errors);
  const mgmtNets: string[] = [];
  for (const part of (env[`${p}_MANAGEMENT_NETS`] ?? '').split(',').map((s) => s.trim()).filter(Boolean)) {
    const n = net(part, `${p}_MANAGEMENT_NETS entry "${part}"`, errors);
    if (n.text) mgmtNets.push(n.text);
  }
  if (mgmtNets.length === 0) errors.push(`${p}_MANAGEMENT_NETS must list at least one management network`);
  const clientHost = privateHost(env[`${p}_CLIENT_HOST`], `${p}_CLIENT_HOST`, errors);
  const serverHost = privateHost(env[`${p}_SERVER_HOST`], `${p}_SERVER_HOST`, errors);
  if (clientHost && clientNet.cidr && !cidrContains(clientNet.cidr, parseCidr(clientHost) as Cidr)) {
    errors.push(`${p}_CLIENT_HOST is not inside ${p}_CLIENT_NET`);
  }
  if (serverHost && serverNet.cidr && !cidrContains(serverNet.cidr, parseCidr(serverHost) as Cidr)) {
    errors.push(`${p}_SERVER_HOST is not inside ${p}_SERVER_NET`);
  }
  const clientInterface = (env[`${p}_CLIENT_INTERFACE`] ?? '').trim();
  if (!/^[a-z][a-z0-9_]{0,19}$/i.test(clientInterface)) errors.push(`${p}_CLIENT_INTERFACE must be a pfSense interface id such as opt1`);
  if (/^(wan|lan)$/i.test(clientInterface)) errors.push(`${p}_CLIENT_INTERFACE must not be wan or lan`);
  const httpPort = intIn(env[`${p}_SERVER_HTTP_PORT`], `${p}_SERVER_HTTP_PORT`, errors, 80, 1, 65535);
  const sshPort = intIn(env[`${p}_SERVER_SSH_PORT`], `${p}_SERVER_SSH_PORT`, errors, 22, 1, 65535);

  // --- SSH ------------------------------------------------------------------
  const sshUser = (v: string, label: string): string => {
    if (!/^[a-z_][a-z0-9_-]{0,31}$/i.test(v)) errors.push(`${label} must be a plain user name`);
    return v;
  };
  const client: SshHostConfig = {
    host: privateHost(env[`${p}_CLIENT_SSH_HOST`], `${p}_CLIENT_SSH_HOST`, errors),
    user: sshUser((env[`${p}_CLIENT_SSH_USER`] ?? '').trim(), `${p}_CLIENT_SSH_USER`),
    port: intIn(env[`${p}_CLIENT_SSH_PORT`], `${p}_CLIENT_SSH_PORT`, errors, 22, 1, 65535),
  };
  const server: SshHostConfig = {
    host: privateHost(env[`${p}_SERVER_SSH_HOST`], `${p}_SERVER_SSH_HOST`, errors),
    user: sshUser((env[`${p}_SERVER_SSH_USER`] ?? '').trim(), `${p}_SERVER_SSH_USER`),
    port: sshPort,
  };
  const keyPath = required(env, `${p}_SSH_KEY_PATH`, errors);
  const knownHostsPath = required(env, `${p}_SSH_KNOWN_HOSTS`, errors);
  if (keyPath && !fs.existsSync(keyPath)) errors.push(`${p}_SSH_KEY_PATH does not exist: ${keyPath}`);
  if (knownHostsPath && !fs.existsSync(knownHostsPath)) errors.push(`${p}_SSH_KNOWN_HOSTS does not exist: ${knownHostsPath}`);

  const policy: PolicyConfig = {
    descriptionPrefix: MANAGED_PREFIX,
    allowPorts: portList(env.POLICY_ALLOW_PORTS, 'POLICY_ALLOW_PORTS', errors, [80]),
    blockPorts: portList(env.POLICY_BLOCK_PORTS, 'POLICY_BLOCK_PORTS', errors, [22, 80]),
    allowedSources: clientHost ? [clientHost] : [],
    allowedDestinations: serverHost ? [serverHost] : [],
    protectedPatterns: (env.POLICY_PROTECTED_PATTERNS ?? 'anti-lockout,management,default allow,webconfigurator,sshd')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  };

  if (errors.length > 0) return { ok: false, configured: anySet, errors };

  return {
    ok: true,
    config: {
      name,
      apiBase,
      apiHost,
      apiKey,
      caPath,
      allowInsecureTls,
      tlsServername,
      apiTimeoutMs: intIn(env.API_TIMEOUT_MS, 'API_TIMEOUT_MS', errors, 15000, 1000, 120000),
      openapiPath: (env[`${p}_OPENAPI_PATH`] ?? '/schema/openapi').trim() || '/schema/openapi',
      openapiFile: (env[`${p}_OPENAPI_FILE`] ?? '').trim() || null,
      allowRuleCreate: bool(env[`${p}_ALLOW_RULE_CREATE`], `${p}_ALLOW_RULE_CREATE`, errors, false),
      network: {
        managementNets: mgmtNets,
        clientInterface,
        clientNet: clientNet.text,
        serverNet: serverNet.text,
        clientHost,
        serverHost,
        httpPort,
        sshPort,
      },
      ssh: {
        bin: (env.SSH_BIN ?? 'ssh').trim() || 'ssh',
        keygenBin: (env.SSH_KEYGEN_BIN ?? 'ssh-keygen').trim() || 'ssh-keygen',
        addBin: (env.SSH_ADD_BIN ?? 'ssh-add').trim() || 'ssh-add',
        keyPath,
        knownHostsPath,
        connectTimeoutS: intIn(env.SSH_CONNECT_TIMEOUT_S, 'SSH_CONNECT_TIMEOUT_S', errors, 8, 2, 60),
        client,
        server,
      },
      policy,
    },
  };
}

/** The target must be a different firewall, identity and topology from staging; never inferred. */
export function validateTargetSeparation(env: NodeJS.ProcessEnv = process.env): string[] {
  const errors: string[] = [];
  const same = (a: string | undefined, b: string | undefined): boolean => (a ?? '').trim() !== '' && (a ?? '').trim() === (b ?? '').trim();
  if (same(env.TARGET_PFSENSE_URL, env.STAGING_PFSENSE_URL)) errors.push('TARGET_PFSENSE_URL equals STAGING_PFSENSE_URL');
  if (same(env.TARGET_PFSENSE_API_KEY, env.PFSENSE_API_KEY)) errors.push('TARGET_PFSENSE_API_KEY equals the staging API key; a separate identity is required');
  if (same(env.TARGET_CLIENT_SSH_HOST, env.STAGING_CLIENT_SSH_HOST)) errors.push('Target client SSH host equals the staging client host');
  if (same(env.TARGET_SERVER_SSH_HOST, env.STAGING_SERVER_SSH_HOST)) errors.push('Target server SSH host equals the staging server host');
  if (same(env.TARGET_CLIENT_HOST, env.STAGING_CLIENT_HOST) && same(env.TARGET_SERVER_HOST, env.STAGING_SERVER_HOST)) {
    errors.push('Target test endpoints equal the staging test endpoints');
  }
  return errors;
}

/** Non-secret view of an environment for the Settings/Environments pages. */
export function describeEnvironment(name: EnvName, env: NodeJS.ProcessEnv = process.env): Record<string, unknown> {
  const result = loadEnvironmentConfig(name, env);
  const separation = name === 'target' && result.ok ? validateTargetSeparation(env) : [];
  if (!result.ok) {
    return { name, configured: result.configured, ready: false, errors: result.errors };
  }
  const c = result.config;
  return {
    name,
    configured: true,
    ready: separation.length === 0,
    errors: separation,
    apiBase: c.apiBase,
    apiKeyConfigured: true,
    tls: {
      verification: c.allowInsecureTls ? 'DISABLED (insecure override)' : 'enabled',
      caPath: c.caPath,
      servername: c.tlsServername,
      insecureOverride: c.allowInsecureTls,
    },
    network: c.network,
    ssh: {
      bin: c.ssh.bin,
      keyPath: c.ssh.keyPath,
      knownHostsPath: c.ssh.knownHostsPath,
      client: `${c.ssh.client.user}@${c.ssh.client.host}`,
      server: `${c.ssh.server.user}@${c.ssh.server.host}`,
    },
    policy: c.policy,
    ruleCreate: { optedIn: c.allowRuleCreate },
  };
}
