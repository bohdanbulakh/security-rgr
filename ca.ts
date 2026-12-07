// Центр сертифікації (CA) - окремий застосунок. Видає сертифікати серверам
// за запитом CSR і перевіряє сертифікати на запит клієнтів.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import * as pki from './lib/pki.js';
import { checkEnrollToken } from './lib/enroll.js';
import { createLogger } from './lib/log.js';
import { loadEnv } from './lib/env.js';
import { ROOT } from './lib/paths.js';
import topology from './lib/topology.js';

// Відповідь обробника: HTTP-статус і тіло JSON
type Reply = [status: number, body: object];

interface IssuedEntry {
    pem: string;
    serial: string;
}

loadEnv();
const PORT = Number(process.env.CA_PORT) || topology.ca.port;
const log = createLogger('CA');

if (!process.env.ENROLL_SECRET) {
    console.error('ENROLL_SECRET is not set (add it to .env, see .env.example)');
    process.exit(1);
}
const ENROLL_SECRET: string = process.env.ENROLL_SECRET;

// Реєстр: сертифікат можна отримати лише для сервера з топології, який не позначений як rogue
const registry = new Set(
    Object.entries(topology.servers).filter(([, server]) => !server.rogue).map(([name]) => name),
);

const rootKeys = pki.generateKeyPair();
const rootPem = pki.createRootCertificate(rootKeys);
const pkiDir = path.join(ROOT, 'pki');
fs.mkdirSync(pkiDir, { recursive: true });
fs.writeFileSync(path.join(pkiDir, 'root.crt'), rootPem);

// name -> { pem, serial }: чинний сертифікат кожного сервера
const issued = new Map<string, IssuedEntry>();
const revoked = new Set<string>();

function send(res: http.ServerResponse, status: number, body: object): void {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
}

function readJson<T>(req: http.IncomingMessage): Promise<Partial<T>> {
    return new Promise((resolve, reject) => {
        let size = 0;
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > 64 * 1024) {
                reject(new Error('request is too large'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            try {
                resolve(JSON.parse(Buffer.concat(chunks).toString() || '{}'));
            } catch {
                reject(new Error('invalid JSON'));
            }
        });
        req.on('error', reject);
    });
}

function enroll({ name, token, csr }: Partial<{ name: string; token: string; csr: string }>): Reply {
    if (!name || !csr || !registry.has(name)) return [403, { error: `server "${name}" is not registered at CA` }];
    if (!checkEnrollToken(ENROLL_SECRET, name, token)) return [403, { error: 'invalid enrollment token' }];
    let parsed: ReturnType<typeof pki.parseCsr>;
    try {
        parsed = pki.parseCsr(csr);
    } catch (e) {
        return [400, { error: (e as Error).message }];
    }
    if (parsed.commonName !== name) {
        return [400, { error: `CSR is for "${parsed.commonName}", not "${name}"` }];
    }
    const previous = issued.get(name);
    if (previous) revoked.add(previous.serial);
    const cert = pki.issueCertificate({ csrPem: csr, caCertPem: rootPem, caKeyPem: rootKeys.privateKey });
    issued.set(name, { pem: cert.pem, serial: cert.serial });
    log('issue', `certificate for ${name}: serial ${cert.serial.slice(0, 16)}..., valid until ${cert.notAfter.toISOString().slice(0, 10)}`);
    return [200, { cert: cert.pem }];
}

function verify({ cert, name }: Partial<{ cert: string; name: string }>): Reply {
    let result = pki.verifyCertificate(String(cert), rootPem, { expectedName: name });
    if (result.valid) {
        const current = result.subject ? issued.get(result.subject) : undefined;
        if (revoked.has(result.serial)) {
            result = { ...result, valid: false, reason: 'certificate is revoked' };
        } else if (!current || current.serial !== result.serial) {
            result = { ...result, valid: false, reason: 'certificate is not registered at CA' };
        }
    }
    const verdict = result.valid ? 'OK' : `REJECTED (${result.reason})`;
    log('check', `certificate CN=${result.subject} issuer=${result.issuer} for "${name}": ${verdict}`);
    return [200, result];
}

const server = http.createServer(async (req, res) => {
    try {
        const url = new URL(req.url ?? '/', 'http://ca');
        if (req.method === 'GET' && url.pathname === '/root') {
            return send(res, 200, { root: rootPem });
        }
        if (req.method === 'GET' && url.pathname.startsWith('/certs/')) {
            const entry = issued.get(decodeURIComponent(url.pathname.slice('/certs/'.length)));
            return entry ? send(res, 200, { cert: entry.pem }) : send(res, 404, { error: 'not found' });
        }
        if (req.method === 'POST' && url.pathname === '/enroll') {
            return send(res, ...enroll(await readJson(req)));
        }
        if (req.method === 'POST' && url.pathname === '/verify') {
            return send(res, ...verify(await readJson(req)));
        }
        send(res, 404, { error: 'not found' });
    } catch (e) {
        send(res, 400, { error: (e as Error).message });
    }
});

server.listen(PORT, '127.0.0.1', () => {
    const root = pki.describeCertificate(rootPem);
    log('start', `listening on http://127.0.0.1:${PORT}, root "${root.subject}" serial ${root.serial.slice(0, 16)}...`);
    log('start', `registered servers: ${[...registry].join(', ')}`);
});
