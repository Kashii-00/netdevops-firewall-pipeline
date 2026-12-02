import fs from 'node:fs';
import path from 'node:path';
import { REPO_ROOT } from './config.js';

/** Loads KEY=value pairs from .env (or NETDEVOPS_ENV_FILE). Variables already set in the real environment win. */
export function loadDotEnv(): string | null {
  const file = process.env.NETDEVOPS_ENV_FILE || path.join(REPO_ROOT, '.env');
  if (!fs.existsSync(file)) return null;
  process.loadEnvFile(file);
  return file;
}
