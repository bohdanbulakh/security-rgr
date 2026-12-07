// Завантаження змінних середовища з файлу .env у корені проєкту (якщо він є).
// Змінні, уже задані в оточенні процесу, мають пріоритет над значеннями з файлу.
const fs = require('fs');
const path = require('path');

function loadEnv() {
    const file = path.join(__dirname, '..', '.env');
    if (fs.existsSync(file)) process.loadEnvFile(file);
}

module.exports = { loadEnv };
