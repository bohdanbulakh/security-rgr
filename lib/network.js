// Мережевий рівень маршрутизатора: канали з сусідніми маршрутизаторами, підключені
// кінцеві вузли (клієнти й сервери), маршрутизація за станом каналів (link-state)
// і бродкаст по дереву найкоротших шляхів.
const net = require('net');
const { EventEmitter } = require('events');
const { Link } = require('./link');

const DEFAULT_TTL = 16;
const REDIAL_DELAY = 300;

function describe(packet) {
    if (packet.type !== 'tls') return packet.type;
    const { body } = packet;
    return body.t === 'record' ? `tls/record:${body.kind}#${body.seq}` : `tls/${body.t}`;
}

class Network extends EventEmitter {
    constructor({ id, port, nodes, neighbors, hosts, linkOptions, log }) {
        super();
        this.id = id;
        this.port = port;
        this.nodes = nodes;
        this.neighbors = neighbors;
        // Кінцеві вузли, які можуть підключитися до цього маршрутизатора: ім'я -> роль
        this.allowedHosts = hosts;
        this.hosts = new Map();
        this.linkOptions = linkOptions;
        this.log = log;
        this.links = new Map();
        this.disabled = new Set();
        // База стану каналів: маршрутизатор -> { seq, neighbors, hosts }
        this.lsdb = new Map();
        this.lsaSeq = 0;
        this.routes = new Map();
        this.hostRouters = new Map();
        this.seenBroadcasts = new Set();
        this.tamper = false;
        this.closedLinkStats = [];
    }

    start() {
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

    dial(peer) {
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

    attach(socket, expectedPeer) {
        const link = new Link(socket, this.linkOptions);
        link.send({ type: 'link-hello', id: this.id });
        link.on('packet', (packet) => {
            if (link.host) return this.onHostPacket(packet, link.host);
            if (link.peer) return this.onPacket(packet, link.peer);
            if (packet.type === 'host-hello' && !expectedPeer) return this.attachHost(link, packet);
            const peer = packet.id;
            const allowed = packet.type === 'link-hello'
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
                link.send({ type: 'lsa', origin, ...entry });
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
            if (!link.peer || this.links.get(link.peer) !== link) return;
            this.links.delete(link.peer);
            this.closedLinkStats.push(link.stats);
            this.log('link', `link down: ${this.id} <-> ${link.peer}`);
            this.originateLsa();
            if (this.id < link.peer) setTimeout(() => this.dial(link.peer), REDIAL_DELAY);
        });
    }

    // Кінцевий вузол (клієнт або сервер) підключається до свого маршрутизатора.
    // Це локальне з'єднання, тому воно не обмежене швидкістю радіоканалу.
    attachHost(link, hello) {
        const role = this.allowedHosts[hello.id];
        if (!role || this.hosts.has(hello.id)) {
            link.send({ type: 'host-reject', reason: `${hello.id} is not attached to router ${this.id}` });
            link.end();
            return;
        }
        link.host = hello.id;
        link.bandwidth = Infinity;
        link.latency = 0;
        this.hosts.set(hello.id, link);
        link.send({ type: 'host-accept', router: this.id });
        this.log('link', `${role} ${hello.id} attached`);
        this.originateLsa();
    }

    onHostPacket(packet, host) {
        if (packet.type === 'bcast') {
            return this.onBroadcast({ ...packet, src: host, origin: this.id, hops: 0 }, null);
        }
        if (packet.type !== 'tls') return;
        // Кінцевий вузол не може підставити чужу адресу відправника
        return this.route({ type: 'tls', src: host, dst: packet.dst, ttl: DEFAULT_TTL, hops: 0, body: packet.body }, host);
    }

    onPacket(packet, from) {
        switch (packet.type) {
            case 'lsa':
                return this.onLsa(packet, from);
            case 'link-down':
                this.disabled.add(from);
                this.links.get(from)?.close();
                return;
            case 'bcast':
                return this.onBroadcast(packet, from);
            default:
                return this.route(packet, from);
        }
    }

    // ---------- маршрутизація ----------

    // Власне оголошення стану каналів (LSA): живі сусіди і підключені кінцеві вузли
    originateLsa() {
        this.lsaSeq++;
        const neighbors = [...this.links.keys()].sort();
        const hosts = [...this.hosts.keys()].sort();
        this.lsdb.set(this.id, { seq: this.lsaSeq, neighbors, hosts });
        this.flood({ type: 'lsa', origin: this.id, seq: this.lsaSeq, neighbors, hosts }, null);
        this.recompute();
    }

    onLsa(packet, from) {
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

    flood(packet, except) {
        for (const [peer, link] of this.links) {
            if (peer !== except) link.send(packet);
        }
    }

    // Граф мережі: ребро є, лише якщо обидва вузли оголосили одне одного сусідами
    graph() {
        const adjacency = new Map();
        for (const [node, entry] of this.lsdb) {
            const list = entry.neighbors.filter((other) => this.lsdb.get(other)?.neighbors.includes(node));
            adjacency.set(node, list.sort());
        }
        return adjacency;
    }

    // Пошук у ширину: дерево найкоротших шляхів (у хопах) з коренем root
    shortestPathTree(root) {
        const adjacency = this.graph();
        const parent = new Map([[root, null]]);
        const distance = new Map([[root, 0]]);
        const queue = [root];
        while (queue.length) {
            const node = queue.shift();
            for (const next of adjacency.get(node) || []) {
                if (parent.has(next)) continue;
                parent.set(next, node);
                distance.set(next, distance.get(node) + 1);
                queue.push(next);
            }
        }
        return { parent, distance };
    }

    recompute() {
        const { parent, distance } = this.shortestPathTree(this.id);
        const routes = new Map();
        for (const [node] of parent) {
            if (node === this.id) continue;
            const path = [node];
            while (parent.get(path[0]) !== null) path.unshift(parent.get(path[0]));
            routes.set(node, { next: path[1], hops: distance.get(node), path });
        }
        // Кінцевий вузол досяжний через маршрутизатор, який оголосив його у своєму LSA
        const hostRouters = new Map();
        for (const [router, entry] of this.lsdb) {
            if (router !== this.id && !routes.has(router)) continue;
            for (const host of entry.hosts || []) hostRouters.set(host, router);
        }
        this.hostRouters = hostRouters;
        const signature = (table) => JSON.stringify([...table].map(([node, route]) => [node, route.next]).sort());
        const changed = signature(routes) !== signature(this.routes);
        this.routes = routes;
        if (changed) {
            const total = Object.keys(this.nodes).length - 1;
            this.log('route', `routes updated: ${routes.size}/${total} routers reachable`);
            this.emit('routes', routes);
        }
    }

    routingTable() {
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
    route(packet, from) {
        const local = this.hosts.get(packet.dst);
        if (local) {
            packet.hops++;
            local.send(packet);
            if (from && this.links.has(from)) {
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
        const route = router && this.routes.get(router);
        if (!route) {
            this.log('drop', `${describe(packet)} ${packet.src} -> ${packet.dst}: no route`);
            this.hosts.get(packet.src)?.send({ type: 'unreachable', dst: packet.dst });
            return;
        }
        if (this.tamper && packet.type === 'tls' && packet.body.t === 'record') {
            // Атака "людина посередині": змінюємо один біт шифротексту
            const ct = Buffer.from(packet.body.ct, 'base64');
            ct[0] ^= 0x01;
            packet.body.ct = ct.toString('base64');
            this.log('evil', `tampered with ${describe(packet)} ${packet.src} -> ${packet.dst} (flipped 1 bit of ciphertext)`);
        }
        packet.hops++;
        const { frames } = this.links.get(route.next).send(packet);
        const source = this.hosts.has(from) ? `from local host ${from}` : `from ${from}`;
        this.log('fwd', `${describe(packet)} ${packet.src} -> ${packet.dst}: ${source} to ${route.next} (${frames} frames)`);
    }

    // ---------- бродкаст ----------

    // Бродкаст іде по дереву найкоротших шляхів з коренем у маршрутизаторі відправника
    // (reverse path forwarding): кожен маршрутизатор пересилає копію лише своїм дочірнім
    // маршрутизаторам у цьому дереві, тому кожен отримує повідомлення рівно один раз.
    // Підключеним кінцевим вузлам маршрутизатор віддає копію локально.
    onBroadcast(packet, from) {
        const key = `${packet.src}:${packet.bid}`;
        if (this.seenBroadcasts.has(key)) {
            this.log('bcast', `${key} duplicate from ${from} dropped`);
            return;
        }
        this.seenBroadcasts.add(key);
        if (this.seenBroadcasts.size > 1000) {
            this.seenBroadcasts.delete(this.seenBroadcasts.values().next().value);
        }
        const { parent } = this.shortestPathTree(packet.origin);
        const children = [...parent.entries()]
            .filter(([node, up]) => up === this.id && this.links.has(node))
            .map(([node]) => node);
        for (const child of children) {
            this.links.get(child).send({ ...packet, hops: packet.hops + 1 });
        }
        const locals = [...this.hosts.keys()].filter((host) => host !== packet.src);
        for (const host of locals) this.hosts.get(host).send(packet);
        const source = from ? `from ${from}` : `from local host ${packet.src}`;
        const target = children.length ? `forwarded to [${children.join(', ')}]` : 'leaf, not forwarded';
        const delivered = locals.length ? `, delivered to ${locals.join(', ')}` : '';
        this.log('bcast', `${key} ${source}, ${target}${delivered}`);
    }

    // ---------- керування ----------

    shutdownLink(peer) {
        const link = this.links.get(peer);
        if (!link) return false;
        this.disabled.add(peer);
        link.send({ type: 'link-down' });
        link.end();
        return true;
    }

    stats() {
        const all = [...this.closedLinkStats, ...[...this.links.values()].map((link) => link.stats)];
        const total = { packetsOut: 0, framesOut: 0, bytesOut: 0, packetsIn: 0, framesIn: 0, oversized: 0 };
        for (const stats of all) {
            for (const key of Object.keys(total)) total[key] += stats[key];
        }
        return total;
    }
}

module.exports = { Network };
