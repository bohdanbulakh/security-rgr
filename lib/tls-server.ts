// TLS-сервер: відповідає на ClientHello своїм сертифікатом X.509, виданим CA,
// і розшифровує premaster своїм закритим ключем. Рукостискання сервер не ініціює.
import crypto from 'node:crypto';
import type { KeyPair } from './pki.js';
import { MessageType, Role, type ClientHello, type KeyExchange, type ServerHello } from './protocol.js';
import {
    SessionState, TlsEndpoint, VERSION, SUITE, b64, fromB64, short,
    type EndpointOptions, type Session,
} from './tls-common.js';

export interface ServerOptions extends EndpointOptions {
    keys: KeyPair;
    // Сертифікат X.509, виданий CA (у mallory - самопідписаний)
    certPem: string;
}

export class TlsServer extends TlsEndpoint {
    readonly privateKey: crypto.KeyObject;
    private certPem: string;

    constructor({ keys, certPem, ...options }: ServerOptions) {
        super(options);
        this.privateKey = crypto.createPrivateKey(keys.privateKey);
        this.certPem = certPem;
    }

    setCertificate(certPem: string): void {
        this.certPem = certPem;
    }

    // ---------- 2. Відповідь сервера ----------

    protected override onClientHello(src: string, hello: ClientHello): void {
        if (hello.version !== VERSION || !Array.isArray(hello.suites) || !hello.suites.includes(SUITE)) {
            this.sendAlert(src, hello.sid, 'handshake_failure: no common cipher suite');
            return;
        }
        // Новий ClientHello від того самого клієнта замінює старий сеанс
        const old = this.byPeer.get(src);
        if (old) this.fail(old, 'replaced by a new handshake');
        const session = this.newSession({
            sid: hello.sid,
            peer: src,
            role: Role.SERVER,
            state: SessionState.WAIT_KEY_EXCHANGE,
            clientRandom: fromB64(hello.random),
            serverRandom: crypto.randomBytes(32),
        });
        session.transcript.push(JSON.stringify(hello));
        this.log('tls', `<- ${src}: ClientHello (client random ${short(session.clientRandom)})`);
        const reply: ServerHello = { t: MessageType.SERVER_HELLO, sid: session.sid, random: b64(session.serverRandom!), suite: SUITE, certificate: this.certPem };
        session.transcript.push(JSON.stringify(reply));
        this.log('tls', `-> ${src}: ServerHello "привіт сервера" (server random ${short(session.serverRandom!)}) + X.509 certificate`);
        this.transmit(src, reply);
    }

    // ---------- 4. Отримання premaster ----------

    protected override onKeyExchange(session: Session, exchange: KeyExchange): void {
        if (session.state !== SessionState.WAIT_KEY_EXCHANGE) {
            return this.abort(session, 'unexpected_message: key_exchange');
        }
        session.transcript.push(JSON.stringify(exchange));
        let premaster: Buffer;
        try {
            premaster = crypto.privateDecrypt(
                { key: this.privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
                fromB64(exchange.premaster),
            );
        } catch {
            return this.abort(session, 'decrypt_error: cannot decrypt premaster');
        }
        this.log('tls', `<- ${session.peer}: ClientKeyExchange, premaster decrypted with own private key`);
        this.establishKeys(session, premaster);
        session.state = SessionState.WAIT_CLIENT_FINISHED;
    }
}

