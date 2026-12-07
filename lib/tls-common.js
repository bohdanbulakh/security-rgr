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
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { EventEmitter } = require('events');

const VERSION = 'RGR-TLS/1.0';
const SUITE = 'RSA_OAEP_WITH_AES_256_GCM_SHA256';
const READY = 'готовий';
const HANDSHAKE_TIMEOUT = 60 * 1000;
const FILE_CHUNK = 1024;

const b64 = (buffer) => buffer.toString('base64');
const fromB64 = (text) => Buffer.from(text, 'base64');
const short = (buffer) => `${buffer.toString('hex').slice(0, 12)}...`;
const sha256 = (data) => crypto.createHash('sha256').update(data).digest();

// Ключі сеансу з premaster і обох випадкових рядків (аналог PRF у TLS 1.2, на основі HKDF-SHA256)
function deriveKeys(premaster, clientRandom, serverRandom) {
    const master = Buffer.from(crypto.hkdfSync(
        'sha256', premaster, Buffer.concat([clientRandom, serverRandom]), 'master secret', 48,
    ));
    const block = Buffer.from(crypto.hkdfSync(
        'sha256', master, Buffer.concat([serverRandom, clientRandom]), 'key expansion', 32 * 4 + 12 * 2,
    ));
    let offset = 0;
    const take = (size) => block.subarray(offset, (offset += size));
    const client = { key: take(32) };
    const server = { key: take(32) };
    client.iv = take(12);
    server.iv = take(12);
    client.finished = take(32);
    server.finished = take(32);
    return { master, client, server };
}

// Nonce для GCM: фіксований IV сеансу XOR номер запису (як у TLS 1.3), тож nonce ніколи не повторюється
function recordNonce(iv, seq) {
    const nonce = Buffer.from(iv);
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(seq));
    for (let i = 0; i < 8; i++) nonce[4 + i] ^= counter[i];
    return nonce;
}

class TlsError extends Error {}

class TlsEndpoint extends EventEmitter {
    constructor({ transport, id, downloadsDir, log }) {
        super();
        this.transport = transport;
        this.id = id;
        this.downloadsDir = downloadsDir;
        this.log = log;
        this.sessions = new Map();
        this.byPeer = new Map();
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

    transmit(peer, body) {
        if (!this.transport.sendTo(peer, 'tls', body)) throw new TlsError('not attached to the network');
    }

    newSession(fields) {
        const session = { transcript: [], sendSeq: 0, recvSeq: 0, files: new Map(), startedAt: Date.now(), ...fields };
        session.ready = new Promise((resolve, reject) => {
            session.resolve = resolve;
            session.reject = reject;
        });
        session.ready.catch(() => {});
        session.timer = setTimeout(() => this.fail(session, 'handshake timeout'), HANDSHAKE_TIMEOUT);
        this.sessions.set(session.sid, session);
        this.byPeer.set(session.peer, session);
        return session;
    }

    async onMessage(src, body) {
        if (body.t === 'client_hello') return this.onClientHello(src, body);
        const session = this.sessions.get(body.sid);
        if (!session || session.peer !== src) {
            if (body.t !== 'alert') this.log('tls', `<- ${src}: ${body.t} for unknown session ${body.sid}, ignored`);
            return;
        }
        switch (body.t) {
            case 'server_hello':
                return this.onServerHello(session, body);
            case 'key_exchange':
                return this.onKeyExchange(session, body);
            case 'record':
                return this.onRecord(session, body);
            case 'alert':
                this.log('tls', `<- ${src}: alert "${body.reason}"`);
                return this.fail(session, `peer alert: ${body.reason}`);
            default:
                return this.abort(session, `unexpected_message: ${body.t}`);
        }
    }

    // Обробники повідомлень рукостискання, які перевизначають клієнт і сервер
    onClientHello(src, hello) {
        this.log('tls', `<- ${src}: ClientHello rejected: ${this.id} does not accept connections`);
        this.sendAlert(src, hello.sid, 'unexpected_message: not a server');
    }

    onServerHello(session) {
        return this.abort(session, 'unexpected_message: server_hello');
    }

    onKeyExchange(session) {
        return this.abort(session, 'unexpected_message: key_exchange');
    }

    // ---------- 5. Генерація ключів сеансу ----------

    establishKeys(session, premaster) {
        const { master, client, server } = deriveKeys(premaster, session.clientRandom, session.serverRandom);
        session.keys = { client, server };
        // Відбиток master secret: однаковий в обох сторін - доказ, що ключі збіглися
        session.keyId = sha256(master).toString('hex').slice(0, 16);
        this.log('tls', `session keys derived from client random + server random + premaster (master secret id ${session.keyId})`);
    }

    transcriptHash(session) {
        return sha256(session.transcript.join('\n'));
    }

    // ---------- 6. Готовність: Finished "готовий", зашифрований ключем сеансу ----------

    finishedValue(session, side) {
        return crypto.createHmac('sha256', session.keys[side].finished)
            .update(this.transcriptHash(session))
            .digest('base64');
    }

    sendFinished(session) {
        const verify = this.finishedValue(session, session.role);
        const record = this.seal(session, 'finished', { message: READY, verify });
        this.log('tls', `-> ${session.peer}: Finished "${READY}" (encrypted with session key)`);
        this.transmit(session.peer, record);
        if (session.role === 'client') session.transcript.push(verify);
    }

    onFinished(session, payload) {
        const side = session.role === 'client' ? 'server' : 'client';
        const expected = Buffer.from(this.finishedValue(session, side));
        const actual = Buffer.from(String(payload.verify));
        const waiting = session.role === 'client' ? 'wait_server_finished' : 'wait_client_finished';
        if (session.state !== waiting) return this.abort(session, 'unexpected_message: finished');
        if (payload.message !== READY || expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
            return this.abort(session, 'decrypt_error: Finished verification failed');
        }
        this.log('tls', `<- ${session.peer}: Finished "${payload.message}" decrypted, handshake transcript verified`);
        if (session.role === 'server') {
            session.transcript.push(payload.verify);
            this.sendFinished(session);
        }
        this.complete(session);
    }

    // ---------- 7. Завершення рукостискання ----------

    complete(session) {
        session.state = 'established';
        clearTimeout(session.timer);
        this.log('tls', `handshake with ${session.peer} complete in ${Date.now() - session.startedAt} ms: `
            + `secure channel established (AES-256-GCM, key id ${session.keyId})`);
        session.resolve(session);
    }

    // ---------- записи захищеного каналу ----------

    seal(session, kind, payload) {
        const own = session.keys[session.role];
        const seq = session.sendSeq++;
        const cipher = crypto.createCipheriv('aes-256-gcm', own.key, recordNonce(own.iv, seq));
        // Тип і номер запису автентифікуються разом із даними
        cipher.setAAD(Buffer.from(`${session.sid}|${seq}|${kind}`));
        const ct = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final()]);
        return { t: 'record', sid: session.sid, seq, kind, ct: b64(ct), tag: b64(cipher.getAuthTag()) };
    }

    open(session, record) {
        if (!session.keys) throw new Error('no session keys yet');
        if (record.seq !== session.recvSeq) {
            throw new Error(`unexpected sequence number ${record.seq}, expected ${session.recvSeq} (replay or loss)`);
        }
        const peer = session.keys[session.role === 'client' ? 'server' : 'client'];
        const decipher = crypto.createDecipheriv('aes-256-gcm', peer.key, recordNonce(peer.iv, record.seq));
        decipher.setAAD(Buffer.from(`${session.sid}|${record.seq}|${record.kind}`));
        decipher.setAuthTag(fromB64(record.tag));
        const plain = Buffer.concat([decipher.update(fromB64(record.ct)), decipher.final()]);
        session.recvSeq++;
        return JSON.parse(plain.toString());
    }

    onRecord(session, record) {
        let payload;
        try {
            payload = this.open(session, record);
        } catch (e) {
            this.log('tls', `record #${record.seq} (${record.kind}) from ${session.peer} REJECTED: ${e.message}`);
            return this.abort(session, 'bad_record_mac');
        }
        if (record.kind === 'finished') return this.onFinished(session, payload);
        if (session.state !== 'established') return this.abort(session, 'unexpected_message: data before Finished');
        if (record.kind === 'chat') {
            this.log('chat', `${session.peer}: "${payload.text}" (record #${record.seq}, decrypted and authenticated)`);
            this.emit('chat', session.peer, payload.text);
        } else if (record.kind === 'file') {
            this.onFileChunk(session, payload);
        }
    }

    // ---------- прикладні дані ----------

    // Сеанс для передачі даних: клієнт за потреби виконує рукостискання,
    // сервер може відповідати лише в уже встановленому сеансі
    async sessionWith(peer) {
        const session = this.byPeer.get(peer);
        if (session?.state === 'established') return session;
        throw new TlsError(`no established session with ${peer}`);
    }

    async sendText(peer, text) {
        const session = await this.sessionWith(peer);
        const record = this.seal(session, 'chat', { text });
        this.log('chat', `-> ${peer}: "${text}" (record #${record.seq}, ${fromB64(record.ct).length} B ciphertext)`);
        this.transmit(peer, record);
    }

    async sendFile(peer, filePath) {
        const data = fs.readFileSync(filePath);
        const name = path.basename(filePath);
        const digest = sha256(data).toString('hex');
        const session = await this.sessionWith(peer);
        const total = Math.max(1, Math.ceil(data.length / FILE_CHUNK));
        this.log('file', `-> ${peer}: "${name}" ${data.length} B in ${total} encrypted record(s), SHA-256 ${digest.slice(0, 16)}...`);
        for (let index = 0; index < total; index++) {
            const chunk = data.subarray(index * FILE_CHUNK, (index + 1) * FILE_CHUNK);
            this.transmit(peer, this.seal(session, 'file', {
                name, size: data.length, sha256: digest, index, total, data: b64(chunk),
            }));
        }
    }

    onFileChunk(session, chunk) {
        const name = path.basename(String(chunk.name));
        let file = session.files.get(name);
        if (!file) {
            file = { parts: new Array(chunk.total), received: 0 };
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

    sendAlert(peer, sid, reason) {
        try {
            this.transmit(peer, { t: 'alert', sid, reason });
        } catch {
            // немає маршруту - сповіщення не доставити
        }
    }

    abort(session, reason) {
        this.log('tls', `handshake/session with ${session.peer} ABORTED: ${reason}`);
        this.sendAlert(session.peer, session.sid, reason);
        this.fail(session, reason);
    }

    fail(session, reason) {
        if (session.state === 'closed') return;
        session.state = 'closed';
        clearTimeout(session.timer);
        this.sessions.delete(session.sid);
        if (this.byPeer.get(session.peer) === session) this.byPeer.delete(session.peer);
        session.reject(new TlsError(reason));
    }

    describeSessions() {
        return [...this.sessions.values()].map((s) => `${s.peer}: ${s.role}, ${s.state}, key id ${s.keyId || '-'}, `
            + `records sent ${s.sendSeq}, received ${s.recvSeq}`);
    }
}

module.exports = {
    TlsEndpoint, TlsError, deriveKeys, VERSION, SUITE, b64, fromB64, short,
};
