// Демонстрація: запускає CA і всі вузли окремими процесами та проводить сценарій
const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const topology = require('./topology.json');

const ENROLL_SECRET = crypto.randomBytes(16).toString('hex');
const COLORS = {
    CA: '\x1b[90m', A: '\x1b[31m', B: '\x1b[32m', C: '\x1b[33m', D: '\x1b[34m',
    E: '\x1b[35m', F: '\x1b[36m', M: '\x1b[91m', demo: '\x1b[1;97m',
};
const RESET = '\x1b[0m';

fs.mkdirSync(path.join(__dirname, 'logs'), { recursive: true });
const logFile = fs.createWriteStream(path.join(__dirname, 'logs', 'demo.log'));
const processes = new Map();
const waiters = [];

function print(name, line) {
    console.log(`${COLORS[name] || ''}${line}${RESET}`);
    logFile.write(`${line}\n`);
}

function start(name, args, env) {
    const child = spawn(process.execPath, args, {
        cwd: __dirname,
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

function waitFor(name, pattern, timeout = 60000) {
    return new Promise((resolve, reject) => {
        const waiter = { name, pattern, resolve };
        waiter.timer = setTimeout(() => {
            waiters.splice(waiters.indexOf(waiter), 1);
            reject(new Error(`timeout waiting for ${name}: ${pattern}`));
        }, timeout);
        waiters.push(waiter);
    });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let stepNumber = 0;
function step(title) {
    stepNumber++;
    print('demo', '');
    print('demo', `=============== Крок ${stepNumber}. ${title} ===============`);
}

function command(name, line) {
    print('demo', `>>> ${name}$ ${line}`);
    processes.get(name).stdin.write(`${line}\n`);
}

let stopping = false;
function stopAll() {
    stopping = true;
    for (const child of processes.values()) child.kill();
}
process.on('SIGINT', () => {
    stopAll();
    process.exit(130);
});

async function main() {
    const nodes = Object.keys(topology.nodes);
    const others = nodes.length - 1;

    step('Запуск центру сертифікації та вузлів');
    print('demo', `links: ${topology.links.map(([a, b]) => `${a}-${b}`).join(', ')}; `
        + `MTU ${topology.link.mtu} B, ${topology.link.bandwidth} B/s per link`);
    start('CA', ['ca.js'], { ENROLL_SECRET });
    await waitFor('CA', /registered nodes/);
    const converged = nodes.map((name) => waitFor(name, new RegExp(`${others}/${others} nodes reachable`)));
    for (const name of nodes) {
        // Зловмисний вузол M не знає секрету реєстрації
        start(name, ['peer.js', name], topology.nodes[name].rogue ? { ENROLL_SECRET: '' } : { ENROLL_SECRET });
    }
    await Promise.all(converged);
    await sleep(1500);

    step('Маршрути вузла A (link-state, найкоротші шляхи)');
    command('A', 'routes');
    await sleep(500);

    step('TLS-рукостискання A <-> F через проміжні вузли B, D, E');
    command('A', 'connect F');
    await waitFor('A', /handshake with F complete/);
    await sleep(300);

    step('Обмін повідомленнями чату по захищеному каналу');
    command('A', 'send F Привіт, F! Це захищене повідомлення від A');
    await waitFor('F', /\[F\] chat\s+A:/);
    command('F', 'send A Привіт, A! Отримав, відповідаю тим самим каналом');
    await waitFor('A', /\[A\] chat\s+F:/);
    await sleep(300);

    step('Передача текстового файлу по захищеному каналу');
    command('A', 'file F samples/secret.txt');
    await waitFor('F', /secret\.txt.*SHA-256/);
    await sleep(300);

    step('Бродкаст від C з урахуванням топології');
    command('C', 'bcast Загальне повідомлення для всіх вузлів мережі');
    await Promise.all(nodes.filter((n) => n !== 'C').map((n) => waitFor(n, /message from C/)));
    await sleep(300);

    step('Обрив каналу B-D: перебудова маршрутів');
    command('B', 'down D');
    await waitFor('A', /routes updated/);
    await sleep(1500);
    command('A', 'routes');
    await sleep(300);
    command('A', 'send F Канал B-D впав, а сеанс працює далі через C');
    await waitFor('F', /\[F\] chat\s+A:.*через C/);
    await sleep(300);

    step('Атака: проміжний вузол E змінює зашифрований запис');
    command('E', 'tamper on');
    command('A', 'send F Це повідомлення буде змінене по дорозі');
    await waitFor('F', /REJECTED/);
    await waitFor('A', /alert/);
    command('E', 'tamper off');
    await sleep(300);
    command('A', 'send F Після атаки - нове рукостискання і нові ключі');
    await waitFor('F', /\[F\] chat\s+A:.*нові ключі/);
    await sleep(300);

    step('Атака: вузол M із самопідписаним сертифікатом');
    command('A', 'connect M');
    await waitFor('A', /ABORTED/);
    await sleep(500);

    step('Атака: M пред\'являє справжній сертифікат E');
    command('M', 'steal E');
    await sleep(200);
    command('A', 'connect M');
    await waitFor('A', /ABORTED/);
    await sleep(500);

    step('Статистика каналів');
    for (const name of ['A', 'D', 'F']) command(name, 'stats');
    command('A', 'sessions');
    await sleep(500);

    print('demo', '');
    print('demo', 'Demo finished, full log: logs/demo.log');
    stopAll();
    logFile.end();
}

main().catch((e) => {
    print('demo', `Demo failed: ${e.message}`);
    stopAll();
    process.exitCode = 1;
});
