// Мережевий рівень маршрутизатора: канали з сусідніми маршрутизаторами, підключені
// кінцеві вузли (клієнти й сервери), маршрутизація за станом каналів (link-state)
// і бродкаст по дереву найкоротших шляхів.
import net from 'node:net';
import type { Server, Socket } from 'node:net';
import { Link, type LinkOptions, type LinkStats } from './link.js';
import type { Log } from './log.js';
import {
    MessageType, PacketType,
    type BroadcastPacket, type HostBroadcastPacket, type HostHelloPacket, type HostTlsPacket,
    type LsaPacket, type Packet, type Role, type TlsPacket,
} from './protocol.js';
import type { RouterSpec } from './topology.js';

const DEFAULT_TTL = 16;
const REDIAL_DELAY = 300;

interface LsaEntry {
    seq: number;
    neighbors: string[];
    hosts: string[];
}

export interface Route {
    next: string;
    hops: number;
    path: string[];
}

interface ShortestPathTree {
    parent: Map<string, string | null>;
    distance: Map<string, number>;
}

export interface NetworkOptions {
    id: string;
    port: number;
    nodes: Record<string, RouterSpec>;
    neighbors: string[];
    // Кінцеві вузли, які можуть підключитися до цього маршрутизатора: ім'я -> роль
    hosts: Record<string, Role>;
    linkOptions: LinkOptions;
    log: Log;
}

function describe(packet: TlsPacket): string {
    const { body } = packet;
    return body.t === MessageType.RECORD ? `tls/record:${body.kind}#${body.seq}` : `tls/${body.t}`;
}

export class Network {
    readonly id: string;
    // Режим атаки: змінювати зашифровані записи, які пересилає маршрутизатор
    tamper = false;
    private readonly port: number;
    private readonly nodes: Record<string, RouterSpec>;
    private readonly neighbors: string[];
    private readonly allowedHosts: Record<string, Role>;
    private readonly hosts = new Map<string, Link>();
    private readonly linkOptions: LinkOptions;
    private readonly log: Log;
    private readonly links = new Map<string, Link>();
    private readonly disabled = new Set<string>();
    // База стану каналів: маршрутизатор -> { seq, neighbors, hosts }
    private readonly lsdb = new Map<string, LsaEntry>();
    private lsaSeq = 0;
    private routes = new Map<string, Route>();
    private hostRouters = new Map<string, string>();
    private readonly seenBroadcasts = new Set<string>();
    private readonly closedLinkStats: LinkStats[] = [];
    private server: Server | null = null;

    constructor({ id, port, nodes, neighbors, hosts, linkOptions, log }: NetworkOptions) {
        this.id = id;
        this.port = port;
        this.nodes = nodes;
        this.neighbors = neighbors;
        this.allowedHosts = hosts;
        this.linkOptions = linkOptions;
        this.log = log;
    }

    start(): void {
        this.server = net.createServer((socket) => this.attach(socket, null));
        this.server.listen(this.port, '127.0.0.1', () => {
            this.log('link', `listening on 127.0.0.1:${this.port}, neighbors: ${this.neighbors.join(', ')}`);
        });
        // З'єднання ініціює вузол з меншим іменем, щоб між парою був лише один канал
        for (const peer of this.neighbors) {
            if (this.id < peer) this.dial(peer);
        }
        this.originateLsa();
    }

    private dial(peer: string): void {
        if (this.links.has(peer) || this.disabled.has(peer)) return;
        const socket = net.connect(this.nodes[peer].port, '127.0.0.1');
        const retry = () => {
            socket.destroy();
            setTimeout(() => this.dial(peer), REDIAL_DELAY);
        };
        socket.once('error', retry);
        socket.once('connect', () => {
            socket.off('error', retry);
            this.attach(socket, peer);
        });
    }

    private attach(socket: Socket, expectedPeer: string | null): void {
        const link = new Link(socket, this.linkOptions);
        link.send({ type: PacketType.LINK_HELLO, id: this.id });
        link.on('packet', (packet) => {
            if (link.host) return this.onHostPacket(packet, link.host);
            if (link.peer) return this.onPacket(packet, link.peer);
            if (packet.type === PacketType.HOST_HELLO && !expectedPeer) return this.attachHost(link, packet);
            const peer = packet.type === PacketType.LINK_HELLO ? packet.id : null;
            const allowed = peer !== null
                && this.neighbors.includes(peer)
                && (!expectedPeer || peer === expectedPeer)
                && !this.disabled.has(peer)
                && !this.links.has(peer);
            if (!allowed) {
                link.close();
                return;
            }
            link.peer = peer;
            this.links.set(peer, link);
            this.log('link', `link up: ${this.id} <-> ${peer} (MTU ${link.mtu} B, ${link.bandwidth} B/s)`);
            // Новому сусіду передаємо всю базу стану каналів
            for (const [origin, entry] of this.lsdb) {
                link.send({ type: PacketType.LSA, origin, ...entry });
            }
            this.originateLsa();
        });
        link.on('close', () => {
            if (link.host) {
                if (this.hosts.get(link.host) !== link) return;
                this.hosts.delete(link.host);
                this.log('link', `${link.host} disconnected`);
                this.originateLsa();
                return;
            }
            const peer = link.peer;
            if (!peer || this.links.get(peer) !== link) return;
            this.links.delete(peer);
            this.closedLinkStats.push(link.stats);
            this.log('link', `link down: ${this.id} <-> ${peer}`);
            this.originateLsa();
            if (this.id < peer) setTimeout(() => this.dial(peer), REDIAL_DELAY);
        });
    }

    // Кінцевий вузол (клієнт або сервер) підключається до свого маршрутизатора.
    // Це локальне з'єднання, тому воно не обмежене швидкістю радіоканалу.
    private attachHost(link: Link, hello: HostHelloPacket): void {
        const role = this.allowedHosts[hello.id];
        if (!role || this.hosts.has(hello.id)) {
            link.send({ type: PacketType.HOST_REJECT, reason: `${hello.id} is not attached to router ${this.id}` });
            link.end();
            return;
        }
        link.host = hello.id;
        link.bandwidth = Infinity;
        link.latency = 0;
        this.hosts.set(hello.id, link);
        link.send({ type: PacketType.HOST_ACCEPT, router: this.id });
        this.log('link', `${role} ${hello.id} attached`);
        this.originateLsa();
    }

    private onHostPacket(packet: Packet, host: string): void {
        if (packet.type === PacketType.BCAST) {
            const { bid, body } = packet as HostBroadcastPacket;
            return this.onBroadcast({ type: PacketType.BCAST, bid, body, src: host, origin: this.id, hops: 0 }, null);
        }
        if (packet.type !== PacketType.TLS) return;
        // Кінцевий вузол не може підставити чужу адресу відправника
        const { dst, body } = packet as HostTlsPacket;
        return this.route({ type: PacketType.TLS, src: host, dst, ttl: DEFAULT_TTL, hops: 0, body }, host);
    }

    private onPacket(packet: Packet, from: string): void {
        switch (packet.type) {
            case PacketType.LSA:
                return this.onLsa(packet, from);
            case PacketType.LINK_DOWN:
                this.disabled.add(from);
                this.links.get(from)?.close();
                return;
            case PacketType.BCAST:
                return this.onBroadcast(packet as BroadcastPacket, from);
            case PacketType.TLS:
                return this.route(packet as TlsPacket, from);
            default:
        }
    }

    // ---------- маршрутизація ----------

    // Власне оголошення стану каналів (LSA): живі сусіди і підключені кінцеві вузли
    private originateLsa(): void {
        this.lsaSeq++;
        const neighbors = [...this.links.keys()].sort();
        const hosts = [...this.hosts.keys()].sort();
        this.lsdb.set(this.id, { seq: this.lsaSeq, neighbors, hosts });
        this.flood({ type: PacketType.LSA, origin: this.id, seq: this.lsaSeq, neighbors, hosts }, null);
        this.recompute();
    }

    private onLsa(packet: LsaPacket, from: string): void {
        const current = this.lsdb.get(packet.origin);
        if (packet.origin === this.id) {
            // Після перезапуску в мережі можуть ходити старі LSA цього вузла: перебиваємо їх
            if (packet.seq >= this.lsaSeq) {
                this.lsaSeq = packet.seq;
                this.originateLsa();
            }
            return;
        }
        if (current && packet.seq <= current.seq) return;
        this.lsdb.set(packet.origin, { seq: packet.seq, neighbors: packet.neighbors, hosts: packet.hosts || [] });
        this.flood(packet, from);
        this.recompute();
    }

    private flood(packet: LsaPacket, except: string | null): void {
        for (const [peer, link] of this.links) {
            if (peer !== except) link.send(packet);
        }
    }

    // Граф мережі: ребро є, лише якщо обидва вузли оголосили одне одного сусідами
    private graph(): Map<string, string[]> {
        const adjacency = new Map<string, string[]>();
        for (const [node, entry] of this.lsdb) {
            const list = entry.neighbors.filter((other) => this.lsdb.get(other)?.neighbors.includes(node));
            adjacency.set(node, list.sort());
        }
        return adjacency;
    }

    // Пошук у ширину: дерево найкоротших шляхів (у хопах) з коренем root
    private shortestPathTree(root: string): ShortestPathTree {
        const adjacency = this.graph();
        const parent = new Map<string, string | null>([[root, null]]);
        const distance = new Map<string, number>([[root, 0]]);
        const queue = [root];
        while (queue.length) {
            const node = queue.shift()!;
            for (const next of adjacency.get(node) || []) {
                if (parent.has(next)) continue;
                parent.set(next, node);
                distance.set(next, distance.get(node)! + 1);
                queue.push(next);
            }
        }
        return { parent, distance };
    }

    private recompute(): void {
        const { parent, distance } = this.shortestPathTree(this.id);
        const routes = new Map<string, Route>();
        for (const [node] of parent) {
            if (node === this.id) continue;
            const path = [node];
            for (let up = parent.get(node); up; up = parent.get(up)) path.unshift(up);
            routes.set(node, { next: path[1], hops: distance.get(node)!, path });
        }
        // Кінцевий вузол досяжний через маршрутизатор, який оголосив його у своєму LSA
        const hostRouters = new Map<string, string>();
        for (const [router, entry] of this.lsdb) {
            if (router !== this.id && !routes.has(router)) continue;
            for (const host of entry.hosts || []) hostRouters.set(host, router);
        }
        this.hostRouters = hostRouters;
        const signature = (table: Map<string, Route>) => JSON.stringify([...table].map(([node, route]) => [node, route.next]).sort());
        const changed = signature(routes) !== signature(this.routes);
        this.routes = routes;
        if (changed) {
            const total = Object.keys(this.nodes).length - 1;
            this.log('route', `routes updated: ${routes.size}/${total} routers reachable`);
        }
    }

    routingTable(): string[] {
        const routers = [...this.routes.entries()]
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([node, route]) => `${node}: next hop ${route.next}, ${route.hops} hop(s), path ${route.path.join(' -> ')}`);
        const hosts = [...this.hostRouters.entries()]
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([host, router]) => `${host}: ${router === this.id ? 'attached here' : `behind router ${router}`}`);
        return [...routers, ...hosts];
    }

    // ---------- одноадресна передача ----------

    // Пакет до кінцевого вузла: або віддати локально підключеному, або переслати
    // наступному маршрутизатору на шляху до маршрутизатора отримувача
    private route(packet: TlsPacket, from: string): void {
        const local = this.hosts.get(packet.dst);
        if (local) {
            packet.hops++;
            local.send(packet);
            if (this.links.has(from)) {
                this.log('fwd', `${describe(packet)} ${packet.src} -> ${packet.dst}: from ${from} to local host`);
            }
            return;
        }
        packet.ttl--;
        if (packet.ttl <= 0) {
            this.log('drop', `${describe(packet)} ${packet.src} -> ${packet.dst}: TTL expired`);
            return;
        }
        const router = this.hostRouters.get(packet.dst);
        const route = router ? this.routes.get(router) : undefined;
        if (!route) {
            this.log('drop', `${describe(packet)} ${packet.src} -> ${packet.dst}: no route`);
            this.hosts.get(packet.src)?.send({ type: PacketType.UNREACHABLE, dst: packet.dst });
            return;
        }
        if (this.tamper && packet.body.t === MessageType.RECORD) {
            // Атака "людина посередині": змінюємо один біт шифротексту
            const ct = Buffer.from(packet.body.ct, 'base64');
            ct[0] ^= 0x01;
            packet.body.ct = ct.toString('base64');
            this.log('evil', `tampered with ${describe(packet)} ${packet.src} -> ${packet.dst} (flipped 1 bit of ciphertext)`);
        }
        packet.hops++;
        const { frames } = this.links.get(route.next)!.send(packet);
        const source = this.hosts.has(from) ? `from local host ${from}` : `from ${from}`;
        this.log('fwd', `${describe(packet)} ${packet.src} -> ${packet.dst}: ${source} to ${route.next} (${frames} frames)`);
    }

    // ---------- бродкаст ----------

    // Бродкаст іде по дереву найкоротших шляхів з коренем у маршрутизаторі відправника
    // (reverse path forwarding): кожен маршрутизатор пересилає копію лише своїм дочірнім
    // маршрутизаторам у цьому дереві, тому кожен отримує повідомлення рівно один раз.
    // Підключеним кінцевим вузлам маршрутизатор віддає копію локально.
    private onBroadcast(packet: BroadcastPacket, from: string | null): void {
        const key = `${packet.src}:${packet.bid}`;
        if (this.seenBroadcasts.has(key)) {
            this.log('bcast', `${key} duplicate from ${from} dropped`);
            return;
        }
        this.seenBroadcasts.add(key);
        if (this.seenBroadcasts.size > 1000) {
            this.seenBroadcasts.delete(this.seenBroadcasts.values().next().value!);
        }
        const { parent } = this.shortestPathTree(packet.origin);
        const children = [...parent.entries()]
            .filter(([node, up]) => up === this.id && this.links.has(node))
            .map(([node]) => node);
        for (const child of children) {
            this.links.get(child)!.send({ ...packet, hops: packet.hops + 1 });
        }
        const locals = [...this.hosts.keys()].filter((host) => host !== packet.src);
        for (const host of locals) this.hosts.get(host)!.send(packet);
        const source = from ? `from ${from}` : `from local host ${packet.src}`;
        const target = children.length ? `forwarded to [${children.join(', ')}]` : 'leaf, not forwarded';
        const delivered = locals.length ? `, delivered to ${locals.join(', ')}` : '';
        this.log('bcast', `${key} ${source}, ${target}${delivered}`);
    }

    // ---------- керування ----------

    shutdownLink(peer: string): boolean {
        const link = this.links.get(peer);
        if (!link) return false;
        this.disabled.add(peer);
        link.send({ type: PacketType.LINK_DOWN });
        link.end();
        return true;
    }

    stats(): LinkStats {
        const all = [...this.closedLinkStats, ...[...this.links.values()].map((link) => link.stats)];
        const total: LinkStats = { packetsOut: 0, framesOut: 0, bytesOut: 0, packetsIn: 0, framesIn: 0, oversized: 0 };
        for (const stats of all) {
            for (const key of Object.keys(total) as (keyof LinkStats)[]) total[key] += stats[key];
        }
        return total;
    }
}
