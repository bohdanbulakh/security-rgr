// TLS-сервер - окремий застосунок. Під час запуску генерує ключі, отримує сертифікат
// у центрі сертифікації за запитом CSR і підключається до свого маршрутизатора.
// Приймає рукостискання від клієнтів з будь-якої частини мережі.
const path = require('path');
const pki = require('./lib/pki');
const broadcast = require('./lib/broadcast');
const { enrollToken } = require('./lib/enroll');
const { createCaClient } = require('./lib/ca-client');
const { HostLink } = require('./lib/host');
const { TlsServer } = require('./lib/tls-server');
const { runCommands } = require('./lib/cli');
const { createLogger } = require('./lib/log');
const { loadEnv } = require('./lib/env');
const topology = require('./topology.json');

const id = process.argv[2];
const spec = topology.servers[id];
if (!spec) {
    console.error(`Usage: node server.js <${Object.keys(topology.servers).join('|')}>`);
    process.exit(1);
}
// Секрет реєстрації з .env отримують лише легітимні сервери, зловмисний mallory його не знає
if (!spec.rogue) loadEnv();

const log = createLogger(id);
const ca = createCaClient(process.env.CA_URL || `http://127.0.0.1:${topology.ca.port}`);

async function main() {
    const rootPem = await ca.fetchRoot();
    const keys = pki.generateKeyPair();
    let certPem;
    if (spec.rogue) {
        certPem = pki.createSelfSignedCertificate(id, keys);
        log('pki', 'rogue server: CA will not issue a certificate, using a self-signed one');
    } else {
        if (!process.env.ENROLL_SECRET) throw new Error('ENROLL_SECRET is not set (add it to .env, see .env.example)');
        const { cert } = await ca.enroll({
            name: id,
            token: enrollToken(process.env.ENROLL_SECRET, id),
            csr: pki.createCsr(id, keys),
        });
        certPem = cert;
        const info = pki.describeCertificate(certPem);
        log('pki', `certificate issued: CN=${info.subject}, issuer "${info.issuer}", serial ${info.serial.slice(0, 12)}...`);
    }

    const transport = new HostLink({
        id,
        role: 'server',
        router: spec.router,
        port: topology.routers[spec.router].port,
        mtu: topology.link.mtu,
        log,
    });
    const tls = new TlsServer({
        transport,
        id,
        keys,
        certPem,
        downloadsDir: path.join(__dirname, 'downloads', id),
        log,
    });
    transport.on('broadcast', (packet) => broadcast.receive(packet, { ca, rootPem, log }));
    transport.start();

    runCommands({
        help() {
            log('cli', 'commands: send <client> <text> | file <client> <path> | bcast <text> | sessions | steal <server> | quit');
        },
        async send(peer, ...words) {
            await tls.sendText(peer, words.join(' '));
        },
        async file(peer, filePath) {
            await tls.sendFile(peer, path.resolve(filePath));
        },
        bcast(...words) {
            const body = broadcast.sign(id, words.join(' '), tls.privateKey);
            const bid = transport.broadcast(body);
            log('bcast', `broadcast ${id}:${bid} "${body.text}" signed with own private key (RSA-PSS)`);
        },
        sessions() {
            const lines = tls.describeSessions();
            log('cli', lines.length ? `sessions of ${id}:` : 'no sessions');
            for (const line of lines) log('cli', `  ${line}`);
        },
        async steal(name) {
            if (!spec.rogue) throw new Error('only a rogue server steals certificates');
            const { cert } = await ca.request('GET', `/certs/${encodeURIComponent(name)}`);
            tls.setCertificate(cert);
            log('evil', `now presenting the real certificate of ${name} (without its private key)`);
        },
        quit() {
            process.exit(0);
        },
    }, log);
}

main().catch((e) => {
    log('fatal', e.message);
    process.exit(1);
});
