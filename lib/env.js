// Завантаження змінних середовища з файлу .env у корені проєкту (якщо він є).
// Змінні, уже задані в оточенні процесу, мають пріоритет над значеннями з файлу.
import fs from 'node:fs';
import path from 'node:path';

function loadEnv() {
    const file = path.join(import.meta.dirname, '..', '.env');
    if (fs.existsSync(file)) process.loadEnvFile(file);
}

export { loadEnv };
