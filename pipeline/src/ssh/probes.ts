import fs from 'node:fs';
import type { ChildProcessWithoutNullStreams } from 'node:child_process';
import type { EnvironmentConfig, SshHostConfig } from '../config.js';
import { execFileSafe, spawnStreaming, type ExecResult } from '../util/exec.js';

/** Result of one fixed probe command. `transport` separates SSH/auth/spawn problems from the remote command's own exit. */
export interface ProbeOutcome {
  key: string;
  title: string;
  command: string;
  where: 'client' | 'server' | 'local';
  transport: 'ok' | 'failure';
  transportDetail?: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  startedAt: string;
}

export interface PersistentHttpLine {
  receivedAt: string;
  text: string;
}

export interface PersistentHttpSession {
  readonly lines: PersistentHttpLine[];
  /** True when the remote script printed `status=200` for at least n requests. */
  successCount(): number;
  /** First ERROR line printed by the remote script, if any. */
  errorLine(): PersistentHttpLine | null;
  exited(): boolean;
  stop(): Promise<{ exitCode: number | null }>;
}

export interface TrafficProbes {
  readonly isMock: boolean;
  checkSshAgent(): Promise<ProbeOutcome>;
  ping(where: 'client' | 'server'): Promise<ProbeOutcome>;
  serverServices(): Promise<ProbeOutcome>;
  serverLocalHttp(): Promise<ProbeOutcome>;
  clientHttp(): Promise<ProbeOutcome>;
  clientSsh(): Promise<ProbeOutcome>;
  startPersistentHttp(opts: { intervalSeconds: number; durationSeconds: number }): Promise<PersistentHttpSession>;
}

/** Only these exact command shapes may ever be sent to a VM. */
const ALLOWED_REMOTE_COMMANDS: RegExp[] = [
  /^echo netdevops-ok$/,
  /^systemctl is-active ssh nginx$/,
  /^curl -I --max-time 5 http:\/\/localhost$/,
  /^curl -I --connect-timeout 5 --max-time 8 http:\/\/\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?$/,
  /^nc -zv -w 5 \d{1,3}(\.\d{1,3}){3} \d{1,5}$/,
  /^python3 - \d{1,3}(\.\d{1,3}){3} \d{1,5} \d{1,3}(\.\d{1,2})? \d{1,3}$/,
];

export function assertAllowedRemoteCommand(cmd: string): void {
  if (!ALLOWED_REMOTE_COMMANDS.some((re) => re.test(cmd))) throw new Error(`Remote command is not on the allowlist: ${cmd}`);
}

function optionPath(p: string): string {
  const forward = p.replace(/\\/g, '/');
  return /\s/.test(forward) ? `"${forward}"` : forward;
}

export function buildSshArgs(cfg: EnvironmentConfig, host: SshHostConfig, remoteCommand: string): string[] {
  assertAllowedRemoteCommand(remoteCommand);
  return [
    '-o', 'BatchMode=yes',
    '-o', 'IdentitiesOnly=yes',
    '-o', 'PasswordAuthentication=no',
    '-o', 'KbdInteractiveAuthentication=no',
    '-o', 'StrictHostKeyChecking=yes',
    '-o', `UserKnownHostsFile=${optionPath(cfg.ssh.knownHostsPath)}`,
    '-o', `ConnectTimeout=${cfg.ssh.connectTimeoutS}`,
    '-o', 'ServerAliveInterval=5',
    '-o', 'ServerAliveCountMax=2',
    '-i', cfg.ssh.keyPath,
    '-p', String(host.port),
    `${host.user}@${host.host}`,
    remoteCommand,
  ];
}

function toOutcome(key: string, title: string, command: string, where: ProbeOutcome['where'], r: ExecResult): ProbeOutcome {
  let transport: 'ok' | 'failure' = 'ok';
  let transportDetail: string | undefined;
  if (r.spawnError) {
    transport = 'failure';
    transportDetail = `could not start ssh: ${r.spawnError}`;
  } else if (r.timedOut) {
    transport = 'failure';
    transportDetail = 'local timeout waiting for the ssh process';
  } else if (where !== 'local' && (r.exitCode === 255 || r.exitCode === null)) {
    transport = 'failure';
    transportDetail = `ssh transport/authentication failure (exit ${r.exitCode ?? 'none'}): ${r.stderr.split('\n').slice(-3).join(' | ').trim()}`;
  }
  return {
    key,
    title,
    command,
    where,
    transport,
    ...(transportDetail ? { transportDetail } : {}),
    exitCode: r.exitCode,
    stdout: r.stdout,
    stderr: r.stderr,
    durationMs: r.durationMs,
    startedAt: r.startedAt,
  };
}

export class SshTrafficProbes implements TrafficProbes {
  readonly isMock = false;
  constructor(private readonly cfg: EnvironmentConfig) {}

  private async remote(where: 'client' | 'server', key: string, title: string, command: string, timeoutMs: number): Promise<ProbeOutcome> {
    const host = where === 'client' ? this.cfg.ssh.client : this.cfg.ssh.server;
    const args = buildSshArgs(this.cfg, host, command);
    const r = await execFileSafe(this.cfg.ssh.bin, args, { timeoutMs });
    return toOutcome(key, title, `ssh ${host.user}@${host.host} ${command}`, where, r);
  }

  /** Verifies the passphrase-protected key is actually loaded in the ssh-agent visible to THIS account. */
  async checkSshAgent(): Promise<ProbeOutcome> {
    const keyPath = this.cfg.ssh.keyPath;
    const pubPath = fs.existsSync(`${keyPath}.pub`) ? `${keyPath}.pub` : keyPath;
    const fp = await execFileSafe(this.cfg.ssh.keygenBin, ['-l', '-f', pubPath], { timeoutMs: 10000 });
    const t0 = fp.startedAt;
    const m = /\b(SHA256:[A-Za-z0-9+/=]+)/.exec(fp.stdout);
    if (fp.exitCode !== 0 || !m) {
      return {
        key: 'ssh_agent',
        title: 'SSH identity is available to the agent',
        command: 'ssh-keygen -l -f <identity>; ssh-add -l',
        where: 'local',
        transport: 'failure',
        transportDetail: `cannot read the fingerprint of the configured SSH identity (${fp.spawnError ?? fp.stderr.trim()})`,
        exitCode: fp.exitCode,
        stdout: fp.stdout,
        stderr: fp.stderr,
        durationMs: fp.durationMs,
        startedAt: t0,
      };
    }
    const list = await execFileSafe(this.cfg.ssh.addBin, ['-l'], { timeoutMs: 10000 });
    const loaded = list.exitCode === 0 && list.stdout.includes(m[1] as string);
    return {
      key: 'ssh_agent',
      title: 'SSH identity is available to the agent',
      command: 'ssh-keygen -l -f <identity>; ssh-add -l',
      where: 'local',
      transport: loaded ? 'ok' : 'failure',
      ...(loaded
        ? {}
        : {
            transportDetail:
              list.exitCode === 2 || list.spawnError
                ? 'ssh-agent is not reachable for this account (start the "OpenSSH Authentication Agent" service)'
                : `identity ${m[1]} is not loaded in the ssh-agent; run: ssh-add <identity> as the account that runs the pipeline`,
          }),
      exitCode: list.exitCode,
      stdout: `identity fingerprint: ${m[1]}\n${list.stdout}`,
      stderr: list.stderr,
      durationMs: fp.durationMs + list.durationMs,
      startedAt: t0,
    };
  }

  ping(where: 'client' | 'server'): Promise<ProbeOutcome> {
    return this.remote(where, `ssh_${where}`, `Fresh management SSH connection to ${where}`, 'echo netdevops-ok', 20000);
  }

  serverServices(): Promise<ProbeOutcome> {
    return this.remote('server', 'server_services', 'Server services active (ssh, nginx)', 'systemctl is-active ssh nginx', 20000);
  }

  serverLocalHttp(): Promise<ProbeOutcome> {
    return this.remote('server', 'server_local_http', 'Server local HTTP (nginx)', 'curl -I --max-time 5 http://localhost', 20000);
  }

  clientHttp(): Promise<ProbeOutcome> {
    const { serverHost, httpPort } = this.cfg.network;
    const url = httpPort === 80 ? `http://${serverHost}` : `http://${serverHost}:${httpPort}`;
    return this.remote('client', 'client_http', 'Client -> server HTTP', `curl -I --connect-timeout 5 --max-time 8 ${url}`, 30000);
  }

  clientSsh(): Promise<ProbeOutcome> {
    const { serverHost, sshPort } = this.cfg.network;
    return this.remote('client', 'client_ssh', 'Client -> server SSH (TCP connect)', `nc -zv -w 5 ${serverHost} ${sshPort}`, 30000);
  }

  async startPersistentHttp(opts: { intervalSeconds: number; durationSeconds: number }): Promise<PersistentHttpSession> {
    const { serverHost, httpPort } = this.cfg.network;
    const command = `python3 - ${serverHost} ${httpPort} ${opts.intervalSeconds} ${opts.durationSeconds}`;
    const script = fs.readFileSync(new URL('../assets/persistent_http.py', import.meta.url), 'utf8');
    const args = buildSshArgs(this.cfg, this.cfg.ssh.client, command);
    const lines: PersistentHttpLine[] = [];
    const proc = spawnStreaming(this.cfg.ssh.bin, args, {
      input: script,
      onLine: (stream, text) => {
        if (stream === 'stdout') lines.push({ receivedAt: new Date().toISOString(), text });
        else if (text.trim()) lines.push({ receivedAt: new Date().toISOString(), text: `[stderr] ${text}` });
      },
    });
    let exited = false;
    let exitCode: number | null = null;
    void proc.done.then((d) => {
      exited = true;
      exitCode = d.exitCode;
    });
    const child: ChildProcessWithoutNullStreams = proc.child;
    return {
      lines,
      successCount: () => lines.filter((l) => /\bstatus=200\b/.test(l.text)).length,
      errorLine: () => lines.find((l) => /\bERROR\b/.test(l.text) || l.text.startsWith('[stderr]')) ?? null,
      exited: () => exited,
      // Only our own local ssh process is terminated; the remote script is itself time-bounded.
      stop: async () => {
        if (!exited) child.kill('SIGTERM');
        await Promise.race([proc.done, new Promise((r) => setTimeout(r, 3000))]);
        if (!exited) child.kill('SIGKILL');
        return { exitCode };
      },
    };
  }
}
