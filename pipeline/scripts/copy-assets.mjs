// Copies non-TypeScript assets (the fixed persistent-HTTP probe script) into dist.
import { cpSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
mkdirSync(join(root, 'dist', 'assets'), { recursive: true });
cpSync(join(root, 'src', 'assets'), join(root, 'dist', 'assets'), { recursive: true });
