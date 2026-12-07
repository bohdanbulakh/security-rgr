// Спільна частина клієнта і сервера TLS: сеанси, ключі сеансу, повідомлення Finished,
// захищені записи (AES-256-GCM), чат і передача файлів.
//
//   Клієнт                                              Сервер
//   ClientHello (client random)            ---->
//                                          <----  ServerHello (server random) + сертифікат X.509
//   перевірка сертифіката (корінь + CA-сервер)
//   ClientKeyExchange (premaster, RSA-OAEP) ---->  розшифровка premaster закритим ключем
//   ключі сеансу = HKDF(premaster, client random + server random)
//   Finished "готовий" (AES-256-GCM)       ---->  перевірка
//                                          <----  Finished "готовий" (AES-256-GCM)
//   далі - записи з даними, зашифровані ключами сеансу
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import type { HostLink } from './host.js';
import type { Log } from './log.js';
import {
    MessageType, RecordKind, Role,
    type ChatPayload, type ClientHello, type FilePayload, type FinishedPayload, type KeyExchange,
    type ServerHello, type TlsMessage, type TlsRecord,
} from './protocol.js';

export const VERSION = 'RGR-TLS/1.0';
export const SUITE = 'RSA_OAEP_WITH_AES_256_GCM_SHA256';
const READY = 'готовий';
const HANDSHAKE_TIMEOUT = 60 * 1000;
const FILE_CHUNK = 1024;

// Стани сеансу. Клієнт: WAIT_SERVER_HELLO -> VERIFYING_CERTIFICATE -> WAIT_SERVER_FINISHED,
// сервер: WAIT_KEY_EXCHANGE -> WAIT_CLIENT_FINISHED; далі обидва ESTABLISHED, після помилки CLOSED
export enum SessionState {
    WAIT_SERVER_HELLO = 'wait_server_hello',
    VERIFYING_CERTIFICATE = 'verifying_certificate',
    WAIT_SERVER_FINISHED = 'wait_server_finished',
    WAIT_KEY_EXCHANGE = 'wait_key_exchange',
    WAIT_CLIENT_FINISHED = 'wait_client_finished',
    ESTABLISHED = 'established',
    CLOSED = 'closed',
}

// Ключі одного напрямку: шифрування записів, IV для nonce, перевірка Finished
interface DirectionKeys {
    key: Buffer;
    iv: Buffer;
    finished: Buffer;
}

interface FileTransfer {
    parts: Buffer[];
    received: number;
}

export interface Session {
    sid: string;
    peer: string;
    role: Role;
    state: SessionState;
    clientRandom: Buffer;
    serverRandom?: Buffer;
    // Усі повідомлення рукостискання - від них рахується Finished
    transcript: string[];
    keys?: Record<Role, DirectionKeys>;
    keyId?: string;
    sendSeq: number;
    recvSeq: number;
    files: Map<string, FileTransfer>;
    startedAt: number;
    timer: NodeJS.Timeout;
    // Завершується, коли рукостискання вдалося, або відхиляється з причиною відмови
    ready: Promise<Session>;
    resolve: (session: Session) => void;
    reject: (error: Error) => void;
}

type NewSession = Pick<Session, 'sid' | 'peer' | 'role' | 'state' | 'clientRandom'> & Partial<Pick<Session, 'serverRandom'>>;

export interface EndpointOptions {
    transport: HostLink;
    id: string;
    downloadsDir: string;
    log: Log;
}

export const b64 = (buffer: Buffer): string => buffer.toString('base64');
export const fromB64 = (text: string): Buffer => Buffer.from(text, 'base64');
export const short = (buffer: Buffer): string => `${buffer.toString('hex').slice(0, 12)}...`;
const sha256 = (data: crypto.BinaryLike): Buffer => crypto.createHash('sha256').update(data).digest();

// Ключі сеансу з premaster і обох випадкових рядків (аналог PRF у TLS 1.2, на основі HKDF-SHA256)
export function deriveKeys(premaster: Buffer, clientRandom: Buffer, serverRandom: Buffer): { master: Buffer } & Record<Role, DirectionKeys> {
    const master = Buffer.from(crypto.hkdfSync(
        'sha256', premaster, Buffer.concat([clientRandom, serverRandom]), 'master secret', 48,
    ));
    const block = Buffer.from(crypto.hkdfSync(
        'sha256', master, Buffer.concat([serverRandom, clientRandom]), 'key expansion', 32 * 4 + 12 * 2,
    ));
    let offset = 0;
    const take = (size: number) => block.subarray(offset, (offset += size));
    const [clientKey, serverKey] = [take(32), take(32)];
    const [clientIv, serverIv] = [take(12), take(12)];
    const [clientFinished, serverFinished] = [take(32), take(32)];
    return {
        master,
        [Role.CLIENT]: { key: clientKey, iv: clientIv, finished: clientFinished },
        [Role.SERVER]: { key: serverKey, iv: serverIv, finished: serverFinished },
    };
}

// Nonce для GCM: фіксований IV сеансу XOR номер запису (як у TLS 1.3), тож nonce ніколи не повторюється
function recordNonce(iv: Buffer, seq: number): Buffer {
    const nonce = Buffer.from(iv);
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(seq));
    for (let i = 0; i < 8; i++) nonce[4 + i] ^= counter[i];
    return nonce;
}

export class TlsError extends Error {}

const other = (role: Role): Role => (role === Role.CLIENT ? Role.SERVER : Role.CLIENT);

interface EndpointEvents {
    chat: [peer: string, text: string];
}

export class TlsEndpoint extends EventEmitter<EndpointEvents> {
    readonly id: string;
    protected readonly transport: HostLink;
    protected readonly downloadsDir: string;
    protected readonly log: Log;
    protected readonly sessions = new Map<string, Session>();
    protected readonly byPeer = new Map<string, Session>();

    constructor({ transport, id, downloadsDir, log }: EndpointOptions) {
        super();
        this.transport = transport;
        this.id = id;
        this.downloadsDir = downloadsDir;
        this.log = log;
        transport.on('packet', (packet) => {
            this.onMessage(packet.src, packet.body).catch((e) => this.log('tls', `error: ${e.message}`));
        });
        transport.on('unreachable', (dst) => {
            const session = this.byPeer.get(dst);
            if (session) {
                this.log('tls', `${dst} is unreachable`);
                this.fail(session, `${dst} is unreachable`);
            }
        });
    }

    protected transmit(peer: string, body: TlsMessage): void {
        if (!this.transport.sendTo(peer, body)) throw new TlsError('not attached to the network');
    }

    protected newSession(fields: NewSession): Session {
        const { promise, resolve, reject } = Promise.withResolvers<Session>();
        promise.catch(() => {});
        const session: Session = {
            ...fields,
            transcript: [],
            sendSeq: 0,
            recvSeq: 0,
            files: new Map(),
            startedAt: Date.now(),
            timer: setTimeout(() => this.fail(session, 'handshake timeout'), HANDSHAKE_TIMEOUT),
            ready: promise,
            resolve,
            reject,
        };
        this.sessions.set(session.sid, session);
        this.byPeer.set(session.peer, session);
        return session;
    }

    private async onMessage(src: string, body: TlsMessage): Promise<void> {
        if (body.t === MessageType.CLIENT_HELLO) return this.onClientHello(src, body);
        const session = this.sessions.get(body.sid);
        if (!session || session.peer !== src) {
            if (body.t !== MessageType.ALERT) this.log('tls', `<- ${src}: ${body.t} for unknown session ${body.sid}, ignored`);
            return;
        }
        switch (body.t) {
            case MessageType.SERVER_HELLO:
                return this.onServerHello(session, body);
            case MessageType.KEY_EXCHANGE:
                return this.onKeyExchange(session, body);
            case MessageType.RECORD:
                return this.onRecord(session, body);
            case MessageType.ALERT:
                this.log('tls', `<- ${src}: alert "${body.reason}"`);
                return this.fail(session, `peer alert: ${body.reason}`);
            default:
                return this.abort(session, `unexpected_message: ${(body as TlsMessage).t}`);
        }
    }

    // Обробники повідомлень рукостискання, які перевизначають клієнт і сервер
    protected onClientHello(src: string, hello: ClientHello): void {
        this.log('tls', `<- ${src}: ClientHello rejected: ${this.id} does not accept connections`);
        this.sendAlert(src, hello.sid, 'unexpected_message: not a server');
    }

    protected onServerHello(session: Session, _hello: ServerHello): void | Promise<void> {
        return this.abort(session, 'unexpected_message: server_hello');
    }

    protected onKeyExchange(session: Session, _exchange: KeyExchange): void {
        return this.abort(session, 'unexpected_message: key_exchange');
    }

    // ---------- 5. Генерація ключів сеансу ----------

    protected establishKeys(session: Session, premaster: Buffer): void {
        const { master, ...keys } = deriveKeys(premaster, session.clientRandom, session.serverRandom!);
        session.keys = keys;
        // Відбиток master secret: однаковий в обох сторін - доказ, що ключі збіглися
        session.keyId = sha256(master).toString('hex').slice(0, 16);
        this.log('tls', `session keys derived from client random + server random + premaster (master secret id ${session.keyId})`);
    }

    private transcriptHash(session: Session): Buffer {
        return sha256(session.transcript.join('\n'));
    }

    // ---------- 6. Готовність: Finished "готовий", зашифрований ключем сеансу ----------

    private finishedValue(session: Session, side: Role): string {
        return crypto.createHmac('sha256', session.keys![side].finished)
            .update(this.transcriptHash(session))
            .digest('base64');
    }

    protected sendFinished(session: Session): void {
        const verify = this.finishedValue(session, session.role);
        const record = this.seal(session, RecordKind.FINISHED, { message: READY, verify } satisfies FinishedPayload);
        this.log('tls', `-> ${session.peer}: Finished "${READY}" (encrypted with session key)`);
        this.transmit(session.peer, record);
        if (session.role === Role.CLIENT) session.transcript.push(verify);
    }

    private onFinished(session: Session, payload: FinishedPayload): void {
        const expected = Buffer.from(this.finishedValue(session, other(session.role)));
        const actual = Buffer.from(String(payload.verify));
        const waiting = session.role === Role.CLIENT ? SessionState.WAIT_SERVER_FINISHED : SessionState.WAIT_CLIENT_FINISHED;
        if (session.state !== waiting) return this.abort(session, 'unexpected_message: finished');
        if (payload.message !== READY || expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
            return this.abort(session, 'decrypt_error: Finished verification failed');
        }
        this.log('tls', `<- ${session.peer}: Finished "${payload.message}" decrypted, handshake transcript verified`);
        if (session.role === Role.SERVER) {
            session.transcript.push(payload.verify);
            this.sendFinished(session);
        }
        this.complete(session);
    }

    // ---------- 7. Завершення рукостискання ----------

    private complete(session: Session): void {
        session.state = SessionState.ESTABLISHED;
        clearTimeout(session.timer);
        this.log('tls', `handshake with ${session.peer} complete in ${Date.now() - session.startedAt} ms: `
            + `secure channel established (AES-256-GCM, key id ${session.keyId})`);
        session.resolve(session);
    }

    // ---------- записи захищеного каналу ----------

    protected seal(session: Session, kind: RecordKind, payload: object): TlsRecord {
        const own = session.keys![session.role];
        const seq = session.sendSeq++;
        const cipher = crypto.createCipheriv('aes-256-gcm', own.key, recordNonce(own.iv, seq));
        // Тип і номер запису автентифікуються разом із даними
        cipher.setAAD(Buffer.from(`${session.sid}|${seq}|${kind}`));
        const ct = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final()]);
        return { t: MessageType.RECORD, sid: session.sid, seq, kind, ct: b64(ct), tag: b64(cipher.getAuthTag()) };
    }

    private open(session: Session, record: TlsRecord): unknown {
        if (!session.keys) throw new Error('no session keys yet');
        if (record.seq !== session.recvSeq) {
            throw new Error(`unexpected sequence number ${record.seq}, expected ${session.recvSeq} (replay or loss)`);
        }
        const peer = session.keys[other(session.role)];
        const decipher = crypto.createDecipheriv('aes-256-gcm', peer.key, recordNonce(peer.iv, record.seq));
        decipher.setAAD(Buffer.from(`${session.sid}|${record.seq}|${record.kind}`));
        decipher.setAuthTag(fromB64(record.tag));
        const plain = Buffer.concat([decipher.update(fromB64(record.ct)), decipher.final()]);
        session.recvSeq++;
        return JSON.parse(plain.toString());
    }

    private onRecord(session: Session, record: TlsRecord): void {
        let payload: unknown;
        try {
            payload = this.open(session, record);
        } catch (e) {
            this.log('tls', `record #${record.seq} (${record.kind}) from ${session.peer} REJECTED: ${(e as Error).message}`);
            return this.abort(session, 'bad_record_mac');
        }
        if (record.kind === RecordKind.FINISHED) return this.onFinished(session, payload as FinishedPayload);
        if (session.state !== SessionState.ESTABLISHED) return this.abort(session, 'unexpected_message: data before Finished');
        if (record.kind === RecordKind.CHAT) {
            const { text } = payload as ChatPayload;
            this.log('chat', `${session.peer}: "${text}" (record #${record.seq}, decrypted and authenticated)`);
            this.emit('chat', session.peer, text);
        } else if (record.kind === RecordKind.FILE) {
            this.onFileChunk(session, payload as FilePayload);
        }
    }

    // ---------- прикладні дані ----------

    // Сеанс для передачі даних: клієнт за потреби виконує рукостискання,
    // сервер може відповідати лише в уже встановленому сеансі
    async sessionWith(peer: string): Promise<Session> {
        const session = this.byPeer.get(peer);
        if (session?.state === SessionState.ESTABLISHED) return session;
        throw new TlsError(`no established session with ${peer}`);
    }

    async sendText(peer: string, text: string): Promise<void> {
        const session = await this.sessionWith(peer);
        const record = this.seal(session, RecordKind.CHAT, { text } satisfies ChatPayload);
        this.log('chat', `-> ${peer}: "${text}" (record #${record.seq}, ${fromB64(record.ct).length} B ciphertext)`);
        this.transmit(peer, record);
    }

    async sendFile(peer: string, filePath: string): Promise<void> {
        const data = fs.readFileSync(filePath);
        const name = path.basename(filePath);
        const digest = sha256(data).toString('hex');
        const session = await this.sessionWith(peer);
        const total = Math.max(1, Math.ceil(data.length / FILE_CHUNK));
        this.log('file', `-> ${peer}: "${name}" ${data.length} B in ${total} encrypted record(s), SHA-256 ${digest.slice(0, 16)}...`);
        for (let index = 0; index < total; index++) {
            const chunk = data.subarray(index * FILE_CHUNK, (index + 1) * FILE_CHUNK);
            this.transmit(peer, this.seal(session, RecordKind.FILE, {
                name, size: data.length, sha256: digest, index, total, data: b64(chunk),
            } satisfies FilePayload));
        }
    }

    private onFileChunk(session: Session, chunk: FilePayload): void {
        const name = path.basename(String(chunk.name));
        let file = session.files.get(name);
        if (!file) {
            file = { parts: new Array<Buffer>(chunk.total), received: 0 };
            session.files.set(name, file);
        }
        if (!file.parts[chunk.index]) {
            file.parts[chunk.index] = fromB64(chunk.data);
            file.received++;
        }
        if (file.received < chunk.total) return;
        session.files.delete(name);
        const data = Buffer.concat(file.parts);
        const digest = sha256(data).toString('hex');
        const ok = digest === chunk.sha256 && data.length === chunk.size;
        fs.mkdirSync(this.downloadsDir, { recursive: true });
        const target = path.join(this.downloadsDir, name);
        fs.writeFileSync(target, data);
        this.log('file', `<- ${session.peer}: "${name}" ${data.length} B saved to ${path.relative(process.cwd(), target)}, `
            + `SHA-256 ${digest.slice(0, 16)}... ${ok ? 'OK' : 'MISMATCH'}`);
    }

    // ---------- помилки ----------

    protected sendAlert(peer: string, sid: string, reason: string): void {
        try {
            this.transmit(peer, { t: MessageType.ALERT, sid, reason });
        } catch {
            // немає маршруту - сповіщення не доставити
        }
    }

    protected abort(session: Session, reason: string): void {
        this.log('tls', `handshake/session with ${session.peer} ABORTED: ${reason}`);
        this.sendAlert(session.peer, session.sid, reason);
        this.fail(session, reason);
    }

    protected fail(session: Session, reason: string): void {
        if (session.state === SessionState.CLOSED) return;
        session.state = SessionState.CLOSED;
        clearTimeout(session.timer);
        this.sessions.delete(session.sid);
        if (this.byPeer.get(session.peer) === session) this.byPeer.delete(session.peer);
        session.reject(new TlsError(reason));
    }

    describeSessions(): string[] {
        return [...this.sessions.values()].map((s) => `${s.peer}: ${s.role}, ${s.state}, key id ${s.keyId || '-'}, `
            + `records sent ${s.sendSeq}, received ${s.recvSeq}`);
    }
}

