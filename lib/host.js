// Підключення кінцевого вузла (клієнта або сервера) до свого маршрутизатора.
// Кінцевий вузол не маршрутизує: усі пакети він віддає маршрутизатору, а той
// доставляє їх через мережу маршрутизаторів до маршрутизатора отримувача.
const net = require('net');
const { EventEmitter } = require('events');
const { Link } = require('./link');

const RECONNECT_DELAY = 300;

function describe(body) {
    return body.t === 'record' ? `tls/record:${body.kind}#${body.seq}` : `tls/${body.t}`;
}

class HostLink extends EventEmitter {
    constructor({ id, role, router, port, mtu, log }) {
        super();
        this.id = id;
        this.role = role;
        this.router = router;
        this.port = port;
        this.mtu = mtu;
        this.log = log;
        this.link = null;
        this.attached = false;
    }

    start() {
        const socket = net.connect(this.port, '127.0.0.1');
        const retry = () => {
            socket.destroy();
            setTimeout(() => this.start(), RECONNECT_DELAY);
        };
        socket.once('error', retry);
        socket.once('connect', () => {
            socket.off('error', retry);
            const link = new Link(socket, { mtu: this.mtu, bandwidth: Infinity, latency: 0 });
            link.on('packet', (packet) => this.onPacket(packet));
            link.on('close', () => {
                this.attached = false;
                this.link = null;
                this.log('link', `connection to router ${this.router} lost`);
                setTimeout(() => this.start(), RECONNECT_DELAY);
            });
            this.link = link;
            link.send({ type: 'host-hello', id: this.id, role: this.role });
        });
    }

    onPacket(packet) {
        switch (packet.type) {
            case 'host-accept':
                this.attached = true;
                this.log('link', `attached to router ${packet.router} as ${this.role} "${this.id}"`);
                this.emit('attached');
                return;
            case 'host-reject':
                this.log('link', `router ${this.router} rejected the connection: ${packet.reason}`);
                return;
            case 'tls':
                return this.emit('packet', packet);
            case 'bcast':
                return this.emit('broadcast', packet);
            case 'unreachable':
                return this.emit('unreachable', packet.dst);
            default:
        }
    }

    sendTo(dst, type, body) {
        if (!this.attached) return false;
        const { frames, bytes } = this.link.send({ type, dst, body });
        this.log('send', `${describe(body)} -> ${dst} via router ${this.router}: ${bytes} B in ${frames} frame(s)`);
        return true;
    }

    broadcast(body) {
        if (!this.attached) throw new Error(`not attached to router ${this.router}`);
        const bid = Math.random().toString(16).slice(2, 10);
        this.link.send({ type: 'bcast', bid, body });
        return bid;
    }
}

module.exports = { HostLink };
