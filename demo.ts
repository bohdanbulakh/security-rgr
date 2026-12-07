// Демонстрація: запускає центр сертифікації, маршрутизатори, сервери і клієнти
// окремими процесами та проводить сценарій
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { setTimeout as sleep } from 'node:timers/promises';
import { ROOT } from './lib/paths.js';
import topology from './lib/topology.js';

interface Waiter {
    name: string;
    pattern: RegExp;
    resolve: (line: string) => void;
    timer: NodeJS.Timeout;
}

const ENROLL_SECRET = crypto.randomBytes(16).toString('hex');
const COLORS: Record<string, string> = {
    CA: '\x1b[90m', A: '\x1b[37m', B: '\x1b[37m', C: '\x1b[37m', D: '\x1b[37m',
    E: '\x1b[37m', F: '\x1b[37m', G: '\x1b[37m',
    server1: '\x1b[36m', server2: '\x1b[34m', client1: '\x1b[32m', client2: '\x1b[33m',
    mallory: '\x1b[91m', demo: '\x1b[1;97m',
};
const RESET = '\x1b[0m';

fs.mkdirSync(path.join(ROOT, 'logs'), { recursive: true });
const logFile = fs.createWriteStream(path.join(ROOT, 'logs', 'demo.log'));
const processes = new Map<string, ChildProcessWithoutNullStreams>();
const waiters: Waiter[] = [];

function print(name: string, line: string): void {
    console.log(`${COLORS[name] || ''}${line}${RESET}`);
    // Процеси можуть дописати рядок уже після закриття лога під час зупинки
    if (!logFile.writableEnded) logFile.write(`${line}\n`);
}

// Кожен застосунок - окремий процес Node.js; скомпільовані файли лежать поруч із demo.js
function start(name: string, [script, ...args]: string[], env: Record<string, string>): void {
    const child = spawn(process.execPath, [path.join(import.meta.dirname, script), ...args], {
        cwd: ROOT,
        env: { ...process.env, ...env },
        stdio: ['pipe', 'pipe', 'pipe'],
    });
    processes.set(name, child);
    for (const stream of [child.stdout, child.stderr]) {
        readline.createInterface({ input: stream }).on('line', (line) => {
            print(name, line);
            for (const waiter of [...waiters]) {
                if (waiter.name === name && waiter.pattern.test(line)) {
                    waiters.splice(waiters.indexOf(waiter), 1);
                    clearTimeout(waiter.timer);
                    waiter.resolve(line);
                }
            }
        });
    }
    child.on('exit', (code) => {
        if (!stopping) print('demo', `!!! process ${name} exited with code ${code}`);
    });
}

function waitFor(name: string, pattern: RegExp, timeout = 60000): Promise<string> {
    const { promise, resolve, reject } = Promise.withResolvers<string>();
    const waiter: Waiter = {
        name,
        pattern,
        resolve,
        timer: setTimeout(() => {
            waiters.splice(waiters.indexOf(waiter), 1);
            reject(new Error(`timeout waiting for ${name}: ${pattern}`));
        }, timeout),
    };
    waiters.push(waiter);
    return promise;
}

let stepNumber = 0;
function step(title: string): void {
    stepNumber++;
    print('demo', '');
    print('demo', `=============== Крок ${stepNumber}. ${title} ===============`);
}

function command(name: string, line: string): void {
    print('demo', `>>> ${name}$ ${line}`);
    processes.get(name)!.stdin.write(`${line}\n`);
}

let stopping = false;
function stopAll(): void {
    stopping = true;
    for (const child of processes.values()) child.kill();
}
process.on('SIGINT', () => {
    stopAll();
    process.exit(130);
});

async function main() {
    const routers = Object.keys(topology.routers);
    const servers = Object.keys(topology.servers);
    const clients = Object.keys(topology.clients);
    const others = routers.length - 1;

    step('Запуск центру сертифікації, маршрутизаторів, серверів і клієнтів');
    print('demo', `routers: ${routers.join(', ')}; links: ${topology.links.map(([a, b]) => `${a}-${b}`).join(', ')}; `
        + `MTU ${topology.link.mtu} B, ${topology.link.bandwidth} B/s per link`);
    print('demo', `servers: ${servers.map((s) => `${s}@${topology.servers[s].router}`).join(', ')}; `
        + `clients: ${clients.map((c) => `${c}@${topology.clients[c].router}`).join(', ')}`);
    start('CA', ['ca.js'], { ENROLL_SECRET });
    await waitFor('CA', /registered servers/);
    const converged = routers.map((name) => waitFor(name, new RegExp(`${others}/${others} routers reachable`)));
    for (const name of routers) start(name, ['router.js', name], {});
    await Promise.all(converged);
    const attached = [...servers, ...clients].map((name) => waitFor(name, /attached to router/));
    for (const name of servers) {
        // Зловмисний сервер mallory не знає секрету реєстрації
        start(name, ['server.js', name], topology.servers[name].rogue ? { ENROLL_SECRET: '' } : { ENROLL_SECRET });
    }
    for (const name of clients) start(name, ['client.js', name], {});
    await Promise.all(attached);
    await sleep(1500);

    step('Маршрути маршрутизатора A (link-state, найкоротші шляхи)');
    command('A', 'routes');
    await sleep(500);

    step('TLS-рукостискання client1 (A) <-> server1 (F) через маршрутизатори B, D, E');
    command('client1', 'connect server1');
    await waitFor('client1', /handshake with server1 complete/);
    await sleep(300);

    step('Обмін повідомленнями чату по захищеному каналу');
    command('client1', 'send server1 Привіт, server1! Це захищене повідомлення від client1');
    await waitFor('server1', /\[server1\] chat\s+client1:/);
    command('server1', 'send client1 Привіт, client1! Отримав, відповідаю тим самим каналом');
    await waitFor('client1', /\[client1\] chat\s+server1:/);
    await sleep(300);

    step('Передача текстового файлу по захищеному каналу');
    command('client1', 'file server1 samples/secret.txt');
    await waitFor('server1', /secret\.txt.*SHA-256/);
    await sleep(300);

    step('Інша пара: client2 (E) <-> server2 (C)');
    command('client2', 'send server2 Привіт, server2! Пише client2 з іншого кінця мережі');
    await waitFor('server2', /\[server2\] chat\s+client2:/);
    await sleep(300);

    step('Бродкаст від server2 з урахуванням топології');
    command('server2', 'bcast Загальне повідомлення для всіх вузлів мережі');
    await Promise.all([...servers, ...clients].filter((n) => n !== 'server2').map((n) => waitFor(n, /message from server2/)));
    await sleep(300);

    step('Обрив каналу B-D: перебудова маршрутів');
    command('B', 'down D');
    await waitFor('A', /routes updated/);
    await sleep(1500);
    command('A', 'routes');
    await sleep(300);
    command('client1', 'send server1 Канал B-D впав, а сеанс працює далі через C');
    await waitFor('server1', /\[server1\] chat\s+client1:.*через C/);
    await sleep(300);

    step('Атака: маршрутизатор E змінює зашифрований запис');
    command('E', 'tamper on');
    command('client1', 'send server1 Це повідомлення буде змінене по дорозі');
    await waitFor('server1', /REJECTED/);
    await waitFor('client1', /alert/);
    command('E', 'tamper off');
    await sleep(300);
    command('client1', 'send server1 Після атаки - нове рукостискання і нові ключі');
    await waitFor('server1', /\[server1\] chat\s+client1:.*нові ключі/);
    await sleep(300);

    step('Атака: сервер mallory із самопідписаним сертифікатом');
    command('client1', 'connect mallory');
    await waitFor('client1', /ABORTED/);
    await sleep(500);

    step('Атака: mallory пред\'являє справжній сертифікат server1');
    command('mallory', 'steal server1');
    await sleep(200);
    command('client1', 'connect mallory');
    await waitFor('client1', /ABORTED/);
    await sleep(500);

    step('Статистика каналів і сеанси');
    for (const name of ['A', 'D', 'F']) command(name, 'stats');
    command('client1', 'sessions');
    command('server1', 'sessions');
    await sleep(500);

    print('demo', '');
    print('demo', 'Demo finished, full log: logs/demo.log');
    stopAll();
    logFile.end();
}

main().catch((e: Error) => {
    print('demo', `Demo failed: ${e.message}`);
    stopAll();
    process.exitCode = 1;
});
