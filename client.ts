// TLS-клієнт - окремий застосунок. Має лише довірений кореневий сертифікат CA,
// власного сертифіката не має. Підключається до свого маршрутизатора і виконує
// рукостискання з будь-яким сервером мережі.
import path from 'node:path';
import * as broadcast from './lib/broadcast.js';
import { createCaClient } from './lib/ca-client.js';
import { HostLink } from './lib/host.js';
import { TlsClient } from './lib/tls-client.js';
import { runCommands } from './lib/cli.js';
import { createLogger } from './lib/log.js';
import { ROOT } from './lib/paths.js';
import { Role } from './lib/protocol.js';
import topology from './lib/topology.js';

const id = process.argv[2] ?? '';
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
        role: Role.CLIENT,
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
        downloadsDir: path.join(ROOT, 'downloads', id),
        log,
    });
    transport.on('broadcast', (packet) => broadcast.receive(packet, { ca, rootPem, log }));
    transport.start();

    runCommands({
        help() {
            log('cli', 'commands: connect <server> | send <server> <text> | file <server> <path> | sessions | quit');
        },
        async connect(peer: string) {
            await tls.connect(peer);
        },
        async send(peer: string, ...words: string[]) {
            await tls.sendText(peer, words.join(' '));
        },
        async file(peer: string, filePath: string) {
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
