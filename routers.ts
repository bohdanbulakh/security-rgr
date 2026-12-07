// Запуск кількох маршрутизаторів одним терміналом: кожен - окремий процес router.js,
// їхні логи йдуть сюди ж (у кожному рядку є ім'я маршрутизатора). Без аргументів
// запускаються всі маршрутизатори з topology.json. Ctrl+C зупиняє всі.
// Командний рядок маршрутизаторів тут недоступний: для команд routes, down, tamper
// запускайте потрібний маршрутизатор окремо (npm run router -- A).
import { spawn, type ChildProcess } from 'node:child_process';
import path from 'node:path';
import { ROOT } from './lib/paths.js';
import topology from './lib/topology.js';

const all = Object.keys(topology.routers);
const ids = process.argv.slice(2).map((id) => id.toUpperCase());
const selected = ids.length ? ids : all;
const unknown = selected.filter((id) => !all.includes(id));
if (unknown.length) {
    console.error(`Unknown router(s): ${unknown.join(', ')}. Available: ${all.join(', ')}`);
    process.exit(1);
}

// Відносний шлях, щоб процеси виглядали як "node dist/router.js X" (так їх знаходить pkill)
const script = path.relative(ROOT, path.join(import.meta.dirname, 'router.js'));
const children = new Map<string, ChildProcess>();
let stopping = false;

for (const id of selected) {
    const child = spawn(process.execPath, [script, id], { cwd: ROOT, stdio: ['ignore', 'inherit', 'inherit'] });
    children.set(id, child);
    child.on('exit', (code, signal) => {
        children.delete(id);
        if (!stopping) console.error(`router ${id} exited (${signal ?? `code ${code}`})`);
        if (!children.size) process.exit(0);
    });
}
console.log(`started routers: ${selected.join(', ')} (Ctrl+C to stop)`);

function stopAll(): void {
    stopping = true;
    for (const child of children.values()) child.kill();
}
process.on('SIGINT', stopAll);
process.on('SIGTERM', stopAll);
