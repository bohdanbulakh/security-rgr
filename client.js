// TLS-клієнт - окремий застосунок. Має лише довірений кореневий сертифікат CA,
// власного сертифіката не має. Підключається до свого маршрутизатора і виконує
// рукостискання з будь-яким сервером мережі.
const path = require('path');
const broadcast = require('./lib/broadcast');
const { createCaClient } = require('./lib/ca-client');
const { HostLink } = require('./lib/host');
const { TlsClient } = require('./lib/tls-client');
const { runCommands } = require('./lib/cli');
const { createLogger } = require('./lib/log');
const topology = require('./topology.json');

const id = process.argv[2];
const spec = topology.clients[id];
if (!spec) {
    console.error(`Usage: node client.js <${Object.keys(topology.clients).join('|')}>`);
    process.exit(1);
}

const log = createLogger(id);
const ca = createCaClient(process.env.CA_URL || `http://127.0.0.1:${topology.ca.port}`);

async function main() {
    // Довірений якір: кореневий сертифікат, отриманий від CA під час запуску
    const rootPem = await ca.fetchRoot();
    log('pki', 'trusted root certificate loaded from CA');

    const transport = new HostLink({
        id,
        role: 'client',
        router: spec.router,
        port: topology.routers[spec.router].port,
        mtu: topology.link.mtu,
        log,
    });
    const tls = new TlsClient({
        transport,
        id,
        rootPem,
        verifyRemote: ca.verify,
        downloadsDir: path.join(__dirname, 'downloads', id),
        log,
    });
    transport.on('broadcast', (packet) => broadcast.receive(packet, { ca, rootPem, log }));
    transport.start();

    runCommands({
        help() {
            log('cli', 'commands: connect <server> | send <server> <text> | file <server> <path> | sessions | quit');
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
        sessions() {
            const lines = tls.describeSessions();
            log('cli', lines.length ? `sessions of ${id}:` : 'no sessions');
            for (const line of lines) log('cli', `  ${line}`);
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
