// Канальний рівень: з'єднання між двома сусідніми вузлами, що імітує повільне радіо.
// Кожен пакет ріжеться на кадри розміром не більше MTU, кадри йдуть по одному
// з затримкою, яка відповідає пропускній здатності каналу.
import { EventEmitter } from 'node:events';
import type { Socket } from 'node:net';
import type { Packet } from './protocol.js';

// Заголовок кадру: id пакета (4 байти), номер кадру (2), кількість кадрів (2)
export const HEADER_SIZE = 8;

export interface LinkOptions {
    // Максимальний розмір кадру, байтів
    mtu: number;
    // Пропускна здатність, байтів/с
    bandwidth: number;
    // Затримка поширення, мс
    latency: number;
}

export interface LinkStats {
    packetsOut: number;
    framesOut: number;
    bytesOut: number;
    packetsIn: number;
    framesIn: number;
    oversized: number;
}

interface PartialPacket {
    count: number;
    parts: Buffer[];
    received: number;
}

interface LinkEvents {
    packet: [Packet];
    close: [];
}

export class Link extends EventEmitter<LinkEvents> {
    readonly mtu: number;
    bandwidth: number;
    latency: number;
    // Хто на іншому кінці: сусідній маршрутизатор або підключений кінцевий вузол
    peer: string | null = null;
    host: string | null = null;
    readonly stats: LinkStats = { packetsOut: 0, framesOut: 0, bytesOut: 0, packetsIn: 0, framesIn: 0, oversized: 0 };
    private readonly socket: Socket;
    private readonly queue: Buffer[] = [];
    private sending = false;
    private closing = false;
    private nextPacketId = 1;
    private readonly partial = new Map<number, PartialPacket>();
    private buffer = Buffer.alloc(0);

    constructor(socket: Socket, { mtu, bandwidth, latency }: LinkOptions) {
        super();
        if (mtu <= HEADER_SIZE) throw new Error(`MTU must be greater than ${HEADER_SIZE}`);
        this.socket = socket;
        this.mtu = mtu;
        this.bandwidth = bandwidth;
        this.latency = latency;

        socket.setNoDelay(true);
        socket.on('data', (data) => this.onData(data));
        socket.on('close', () => this.emit('close'));
        socket.on('error', () => socket.destroy());
    }

    // Повертає кількість кадрів, на які розрізано пакет
    send(packet: Packet): { frames: number; bytes: number } {
        const payload = Buffer.from(JSON.stringify(packet));
        const chunkSize = this.mtu - HEADER_SIZE;
        const count = Math.max(1, Math.ceil(payload.length / chunkSize));
        if (count > 0xffff) throw new Error('packet is too large');
        const id = this.nextPacketId;
        this.nextPacketId = (this.nextPacketId + 1) >>> 0 || 1;
        for (let i = 0; i < count; i++) {
            const header = Buffer.alloc(HEADER_SIZE);
            header.writeUInt32BE(id, 0);
            header.writeUInt16BE(i, 4);
            header.writeUInt16BE(count, 6);
            this.queue.push(Buffer.concat([header, payload.subarray(i * chunkSize, (i + 1) * chunkSize)]));
        }
        this.stats.packetsOut++;
        this.pump();
        return { frames: count, bytes: payload.length };
    }

    private pump(): void {
        if (this.sending) return;
        const frame = this.queue.shift();
        if (!frame) {
            if (this.closing) this.socket.end();
            return;
        }
        if (this.socket.destroyed) return;
        this.sending = true;
        // На TCP кадр передається з 2-байтовою довжиною, щоб отримувач знайшов його межі
        const length = Buffer.alloc(2);
        length.writeUInt16BE(frame.length);
        this.socket.write(Buffer.concat([length, frame]));
        this.stats.framesOut++;
        this.stats.bytesOut += frame.length;
        // Час передачі кадру по повільному каналу + затримка поширення
        const delay = this.latency + (frame.length * 1000) / this.bandwidth;
        setTimeout(() => {
            this.sending = false;
            this.pump();
        }, delay);
    }

    private onData(data: Buffer): void {
        this.buffer = Buffer.concat([this.buffer, data]);
        while (this.buffer.length >= 2) {
            const length = this.buffer.readUInt16BE(0);
            if (this.buffer.length < 2 + length) break;
            const frame = this.buffer.subarray(2, 2 + length);
            this.buffer = this.buffer.subarray(2 + length);
            this.onFrame(frame);
        }
    }

    private onFrame(frame: Buffer): void {
        // Радіо не передає кадри, більші за MTU
        if (frame.length > this.mtu || frame.length < HEADER_SIZE) {
            this.stats.oversized++;
            return;
        }
        this.stats.framesIn++;
        const id = frame.readUInt32BE(0);
        const index = frame.readUInt16BE(4);
        const count = frame.readUInt16BE(6);
        let entry = this.partial.get(id);
        if (!entry) {
            entry = { count, parts: new Array<Buffer>(count), received: 0 };
            this.partial.set(id, entry);
        }
        if (index >= entry.count || entry.parts[index]) return;
        entry.parts[index] = frame.subarray(HEADER_SIZE);
        entry.received++;
        if (entry.received < entry.count) return;
        // Усі кадри на місці - збираємо пакет
        this.partial.delete(id);
        this.stats.packetsIn++;
        let packet: Packet;
        try {
            packet = JSON.parse(Buffer.concat(entry.parts).toString());
        } catch {
            return;
        }
        this.emit('packet', packet);
    }

    // Закрити з'єднання, коли черга кадрів спорожніє
    end(): void {
        this.closing = true;
        this.pump();
    }

    close(): void {
        this.socket.destroy();
    }
}
