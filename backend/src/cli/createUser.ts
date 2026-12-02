import path from 'node:path';
import readline from 'node:readline';
import { REPO_ROOT } from '../config.js';
import { openDatabase, runMigrations } from '../db/database.js';
import { loadDotEnv } from '../env.js';
import { AuditService } from '../services/audit.js';
import { AuthService, ROLES, validatePassword, type Role } from '../services/auth.js';

/** Interactive only: passwords are never accepted from arguments, environment variables or pipes. */
async function main(): Promise<void> {
  if (!process.stdin.isTTY) {
    console.error('This command is interactive and needs a terminal. Passwords are never read from pipes, arguments or environment variables.');
    process.exit(2);
  }
  loadDotEnv();
  const p = process.env.DATABASE_PATH ?? 'data/netdevops.sqlite';
  const db = openDatabase(path.isAbsolute(p) ? p : path.resolve(REPO_ROOT, p));
  runMigrations(db);
  const auth = new AuthService(db, new AuditService(db), { SESSION_SECRET: 'unused-for-user-creation-xxxxxxxxxxxxxxxx', SESSION_TTL_HOURS: 1, SESSION_IDLE_MINUTES: 1 });

  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  let muted = false;
  const rlAny = rl as unknown as { _writeToOutput: (s: string) => void };
  const original = rlAny._writeToOutput.bind(rl);
  rlAny._writeToOutput = (s: string): void => {
    if (muted && s !== '\r\n' && s !== '\n') return;
    original(s);
  };
  const ask = (q: string, hidden = false): Promise<string> =>
    new Promise((resolve) => {
      process.stdout.write(q);
      muted = hidden;
      rl.question('', (a) => {
        muted = false;
        if (hidden) process.stdout.write('\n');
        resolve(a);
      });
    });

  try {
    console.log(`Existing users: ${auth.userCount()}  (roles: ${ROLES.join(', ')})`);
    const username = (await ask('Username: ')).trim();
    const role = (await ask(`Role [${ROLES.join('/')}]: `)).trim() as Role;
    if (!ROLES.includes(role)) throw new Error(`Role must be one of ${ROLES.join(', ')}`);
    const pw1 = await ask('Password (min 12 chars, hidden): ', true);
    const err = validatePassword(pw1, username);
    if (err) throw new Error(err);
    const pw2 = await ask('Repeat password: ', true);
    if (pw1 !== pw2) throw new Error('Passwords do not match');
    const user = await auth.createUser({ username, password: pw1, role }, { id: null, name: 'cli', role: null }, 'cli-user-create');
    console.log(`Created ${user.role} "${user.username}" (id ${user.id}).`);
  } catch (e) {
    console.error(`Failed: ${(e as Error).message}`);
    process.exitCode = 1;
  } finally {
    rl.close();
    db.close();
  }
}

void main();
