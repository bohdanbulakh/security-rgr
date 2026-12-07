// Підключення кінцевого вузла (клієнта або сервера) до свого маршрутизатора.
// Кінцевий вузол не маршрутизує: усі пакети він віддає маршрутизатору, а той
// доставляє їх через мережу маршрутизаторів до маршрутизатора отримувача.
import net from 'node:net';
import { EventEmitter } from 'node:events';
import { Link } from './link.js';
import type { Log } from './log.js';
import {
    MessageType, PacketType,
    type BroadcastBody, type BroadcastPacket, type Packet, type Role, type TlsMessage, type TlsPacket,
} from './protocol.js';

const RECONNECT_DELAY = 300;

function describe(body: TlsMessage): string {
    return body.t === MessageType.RECORD ? `tls/record:${body.kind}#${body.seq}` : `tls/${body.t}`;
}

export interface HostLinkOptions {
    id: string;
    role: Role;
    router: string;
    port: number;
    mtu: number;
    log: Log;
}

interface HostLinkEvents {
    attached: [];
    packet: [TlsPacket];
    broadcast: [BroadcastPacket];
    unreachable: [string];
}

export class HostLink extends EventEmitter<HostLinkEvents> {
    readonly id: string;
    readonly role: Role;
    readonly router: string;
    private readonly port: number;
    private readonly mtu: number;
    private readonly log: Log;
    private link: Link | null = null;
    private attached = false;

    constructor({ id, role, router, port, mtu, log }: HostLinkOptions) {
        super();
        this.id = id;
        this.role = role;
        this.router = router;
        this.port = port;
        this.mtu = mtu;
        this.log = log;
    }

    start(): void {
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
            link.send({ type: PacketType.HOST_HELLO, id: this.id, role: this.role });
        });
    }

    private onPacket(packet: Packet): void {
        switch (packet.type) {
            case PacketType.HOST_ACCEPT:
                this.attached = true;
                this.log('link', `attached to router ${packet.router} as ${this.role} "${this.id}"`);
                this.emit('attached');
                return;
            case PacketType.HOST_REJECT:
                this.log('link', `router ${this.router} rejected the connection: ${packet.reason}`);
                return;
            case PacketType.TLS:
                this.emit('packet', packet as TlsPacket);
                return;
            case PacketType.BCAST:
                this.emit('broadcast', packet as BroadcastPacket);
                return;
            case PacketType.UNREACHABLE:
                this.emit('unreachable', packet.dst);
                return;
            default:
        }
    }

    sendTo(dst: string, body: TlsMessage): boolean {
        if (!this.attached || !this.link) return false;
        const { frames, bytes } = this.link.send({ type: PacketType.TLS, dst, body });
        this.log('send', `${describe(body)} -> ${dst} via router ${this.router}: ${bytes} B in ${frames} frame(s)`);
        return true;
    }

    broadcast(body: BroadcastBody): string {
        if (!this.attached || !this.link) throw new Error(`not attached to router ${this.router}`);
        const bid = Math.random().toString(16).slice(2, 10);
        this.link.send({ type: PacketType.BCAST, bid, body });
        return bid;
    }
}
