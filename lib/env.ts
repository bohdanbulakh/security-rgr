// Завантаження змінних середовища з файлу .env у корені проєкту (якщо він є).
// Змінні, уже задані в оточенні процесу, мають пріоритет над значеннями з файлу.
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './paths.js';

export function loadEnv(): void {
    const file = path.join(ROOT, '.env');
    if (fs.existsSync(file)) process.loadEnvFile(file);
}
