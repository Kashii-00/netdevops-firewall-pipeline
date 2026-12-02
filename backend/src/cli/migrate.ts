import path from 'node:path';
import { REPO_ROOT } from '../config.js';
import { openDatabase, runMigrations } from '../db/database.js';
import { loadDotEnv } from '../env.js';

loadDotEnv();
const p = process.env.DATABASE_PATH ?? 'data/netdevops.sqlite';
const file = path.isAbsolute(p) ? p : path.resolve(REPO_ROOT, p);
const db = openDatabase(file);
const ran = runMigrations(db);
console.log(`database: ${file}`);
console.log(ran.length ? `applied migrations: ${ran.join(', ')}` : 'no pending migrations');
db.close();
