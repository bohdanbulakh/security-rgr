// Маршрутизатор - вузол розподіленої мережі. Тримає повільні радіоканали з сусідніми
// маршрутизаторами, будує маршрути (link-state), пересилає пакети клієнтів і серверів
// та бродкаст. Вмісту TLS-записів маршрутизатор не бачить: лише шифротекст.
import { Network } from './lib/network.js';
import { Role } from './lib/protocol.js';
import { runCommands } from './lib/cli.js';
import { createLogger } from './lib/log.js';
import topology from './lib/topology.js';

const id = process.argv[2] ?? '';
const spec = topology.routers[id];
if (!spec) {
    console.error(`Usage: node router.js <${Object.keys(topology.routers).join('|')}>`);
    process.exit(1);
}

const log = createLogger(id);
const linkOptions = {
    mtu: Number(process.env.MTU) || topology.link.mtu,
    bandwidth: Number(process.env.BANDWIDTH) || topology.link.bandwidth,
    latency: Number(process.env.LATENCY ?? topology.link.latency),
};

const neighbors = topology.links
    .filter((link) => link.includes(id))
    .map(([a, b]) => (a === id ? b : a));
// Клієнти й сервери, які за топологією підключаються саме до цього маршрутизатора
const hosts: Record<string, Role> = {};
for (const [role, group] of [[Role.SERVER, topology.servers], [Role.CLIENT, topology.clients]] as const) {
    for (const [name, host] of Object.entries(group)) {
        if (host.router === id) hosts[name] = role;
    }
}

const network = new Network({ id, port: spec.port, nodes: topology.routers, neighbors, hosts, linkOptions, log });
network.start();

runCommands({
    help() {
        log('cli', 'commands: routes | stats | down <neighbor> | tamper on|off | quit');
    },
    routes() {
        log('cli', `routing table of ${id}:`);
        for (const line of network.routingTable()) log('cli', `  ${line}`);
    },
    stats() {
        const s = network.stats();
        log('cli', `link stats of ${id}: sent ${s.packetsOut} packets in ${s.framesOut} frames (${s.bytesOut} B), `
            + `received ${s.packetsIn} packets in ${s.framesIn} frames, oversized frames dropped: ${s.oversized}`);
    },
    down(peer: string) {
        if (!network.shutdownLink(peer)) throw new Error(`no link to ${peer}`);
        log('cli', `link ${id} <-> ${peer} is going down`);
    },
    tamper(mode: string) {
        network.tamper = mode === 'on';
        log('cli', `tampering with forwarded records: ${network.tamper ? 'ON' : 'off'}`);
    },
    quit() {
        process.exit(0);
    },
}, log);
