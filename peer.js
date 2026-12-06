// Вузол мережі: отримує сертифікат у CA, підключається до сусідів, маршрутизує пакети,
// виконує TLS-рукостискання з будь-яким вузлом і приймає команди з stdin.
const crypto = require('crypto');
const path = require('path');
const readline = require('readline');
const pki = require('./lib/pki');
const { enrollToken } = require('./lib/enroll');
const { Network } = require('./lib/network');
const { TlsLayer } = require('./lib/tls');
const { createLogger } = require('./lib/log');
const topology = require('./topology.json');

const id = process.argv[2];
const spec = topology.nodes[id];
if (!spec) {
    console.error(`Usage: node peer.js <${Object.keys(topology.nodes).join('|')}>`);
    process.exit(1);
}

const log = createLogger(id);
const CA_URL = process.env.CA_URL || `http://127.0.0.1:${topology.ca.port}`;
const linkOptions = {
    mtu: Number(process.env.MTU) || topology.link.mtu,
    bandwidth: Number(process.env.BANDWIDTH) || topology.link.bandwidth,
    latency: Number(process.env.LATENCY ?? topology.link.latency),
};

async function caRequest(method, url, body) {
    const res = await fetch(`${CA_URL}${url}`, {
        method,
        headers: body ? { 'content-type': 'application/json' } : {},
        body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `CA responded ${res.status}`);
    return data;
}

async function fetchRoot() {
    for (let attempt = 0; ; attempt++) {
        try {
            return (await caRequest('GET', '/root')).root;
        } catch (e) {
            if (attempt >= 50) throw new Error(`CA is unavailable: ${e.message}`);
            await new Promise((resolve) => setTimeout(resolve, 200));
        }
    }
}

// Сертифікати інших вузлів для перевірки підписів бродкастів
const certCache = new Map();
async function certificateOf(name, rootPem) {
    if (!certCache.has(name)) {
        const { cert } = await caRequest('GET', `/certs/${encodeURIComponent(name)}`);
        const check = pki.verifyCertificate(cert, rootPem, { expectedName: name });
        if (!check.valid) throw new Error(check.reason);
        certCache.set(name, cert);
    }
    return certCache.get(name);
}

function broadcastPayload(src, text, ts) {
    return Buffer.from(JSON.stringify({ src, text, ts }));
}

async function main() {
    const rootPem = await fetchRoot();
    const keys = pki.generateKeyPair();
    let certPem;
    if (spec.rogue) {
        certPem = pki.createSelfSignedCertificate(id, keys);
        log('pki', 'rogue node: CA will not issue a certificate, using a self-signed one');
    } else {
        if (!process.env.ENROLL_SECRET) throw new Error('ENROLL_SECRET is not set');
        const { cert } = await caRequest('POST', '/enroll', {
            name: id,
            token: enrollToken(process.env.ENROLL_SECRET, id),
            csr: pki.createCsr(id, keys),
        });
        certPem = cert;
        const info = pki.describeCertificate(certPem);
        log('pki', `certificate issued: CN=${info.subject}, issuer "${info.issuer}", serial ${info.serial.slice(0, 12)}...`);
    }

    const neighbors = topology.links
        .filter((link) => link.includes(id))
        .map(([a, b]) => (a === id ? b : a));
    const network = new Network({ id, port: spec.port, nodes: topology.nodes, neighbors, linkOptions, log });
    const tls = new TlsLayer({
        network,
        id,
        keys,
        certPem,
        rootPem,
        verifyRemote: (cert, name) => caRequest('POST', '/verify', { cert, name }),
        downloadsDir: path.join(__dirname, 'downloads', id),
        log,
    });
    const privateKey = crypto.createPrivateKey(keys.privateKey);

    // Бродкаст підписується закритим ключем відправника (RSA-PSS): отримувачі
    // перевіряють підпис сертифікатом відправника, виданим CA
    network.on('broadcast', async (packet) => {
        const { text, ts, signature } = packet.body;
        try {
            const cert = await certificateOf(packet.src, rootPem);
            const ok = crypto.verify(
                'sha256',
                broadcastPayload(packet.src, text, ts),
                { key: new crypto.X509Certificate(cert).publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING },
                Buffer.from(signature, 'base64'),
            );
            log('bcast', `message from ${packet.src} after ${packet.hops} hop(s): "${text}" `
                + `(signature ${ok ? 'valid' : 'INVALID'})`);
        } catch (e) {
            log('bcast', `message from ${packet.src}: "${text}" (cannot verify sender: ${e.message})`);
        }
    });

    network.start();

    const commands = {
        help() {
            log('cli', 'commands: connect <node> | send <node> <text> | file <node> <path> | bcast <text> | '
                + 'routes | sessions | stats | down <neighbor> | tamper on|off | steal <node> | quit');
        },
        async connect(peer) {
            await tls.connect(peer);
        },
        async send(peer, ...words) {
            await tls.sendText(peer, words.join(' '));
        },
        async file(peer, filePath) {
            await tls.sendFile(peer, path.resolve(filePath));
        },
        bcast(...words) {
            const text = words.join(' ');
            const ts = Date.now();
            const signature = crypto.sign('sha256', broadcastPayload(id, text, ts), {
                key: privateKey,
                padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            }).toString('base64');
            const bid = network.broadcast({ text, ts, signature });
            log('bcast', `broadcast ${id}:${bid} "${text}" signed with own private key (RSA-PSS)`);
        },
        routes() {
            log('cli', `routing table of ${id}:`);
            for (const line of network.routingTable()) log('cli', `  ${line}`);
        },
        sessions() {
            const lines = tls.describeSessions();
            log('cli', lines.length ? `sessions of ${id}:` : 'no sessions');
            for (const line of lines) log('cli', `  ${line}`);
        },
        stats() {
            const s = network.stats();
            log('cli', `link stats of ${id}: sent ${s.packetsOut} packets in ${s.framesOut} frames (${s.bytesOut} B), `
                + `received ${s.packetsIn} packets in ${s.framesIn} frames, oversized frames dropped: ${s.oversized}`);
        },
        down(peer) {
            if (!network.shutdownLink(peer)) throw new Error(`no link to ${peer}`);
            log('cli', `link ${id} <-> ${peer} is going down`);
        },
        tamper(mode) {
            network.tamper = mode === 'on';
            log('cli', `tampering with forwarded records: ${network.tamper ? 'ON' : 'off'}`);
        },
        async steal(name) {
            if (!spec.rogue) throw new Error('only a rogue node steals certificates');
            const { cert } = await caRequest('GET', `/certs/${encodeURIComponent(name)}`);
            tls.setCertificate(cert);
            log('evil', `now presenting the real certificate of ${name} (without its private key)`);
        },
        quit() {
            process.exit(0);
        },
    };

    const rl = readline.createInterface({ input: process.stdin, terminal: false });
    rl.on('line', (line) => {
        const [name, ...args] = line.trim().split(/\s+/);
        if (!name) return;
        const command = commands[name];
        if (!command) {
            log('cli', `unknown command "${name}", type "help"`);
            return;
        }
        Promise.resolve()
            .then(() => command(...args))
            .catch((e) => log('cli', `${name} failed: ${e.message}`));
    });
}

main().catch((e) => {
    log('fatal', e.message);
    process.exit(1);
});
