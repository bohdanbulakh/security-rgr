// TLS-клієнт: ініціює рукостискання, перевіряє сертифікат сервера довіреним
// кореневим сертифікатом і в центрі сертифікації, генерує premaster.
// Власного сертифіката і закритого ключа клієнт не має.
import crypto from 'node:crypto';
import * as pki from './pki.js';
import { MessageType, Role, type ClientHello, type KeyExchange, type ServerHello } from './protocol.js';
import {
    SessionState, TlsEndpoint, TlsError, VERSION, SUITE, b64, fromB64, short,
    type EndpointOptions, type Session,
} from './tls-common.js';

export interface ClientOptions extends EndpointOptions {
    // Довірений кореневий сертифікат CA
    rootPem: string;
    // Онлайн-перевірка сертифіката в CA (POST /verify)
    verifyRemote: (cert: string, name: string) => Promise<pki.CertificateCheck>;
}

export class TlsClient extends TlsEndpoint {
    private readonly rootPem: string;
    private readonly verifyRemote: ClientOptions['verifyRemote'];

    constructor({ rootPem, verifyRemote, ...options }: ClientOptions) {
        super(options);
        this.rootPem = rootPem;
        this.verifyRemote = verifyRemote;
    }

    // ---------- 1. Клієнт ініціює рукостискання ----------

    connect(peer: string): Promise<Session> {
        if (peer === this.id) return Promise.reject(new TlsError('cannot connect to itself'));
        const existing = this.byPeer.get(peer);
        if (existing) return existing.ready;
        const session = this.newSession({
            sid: crypto.randomBytes(8).toString('hex'),
            peer,
            role: Role.CLIENT,
            state: SessionState.WAIT_SERVER_HELLO,
            clientRandom: crypto.randomBytes(32),
        });
        const hello: ClientHello = { t: MessageType.CLIENT_HELLO, sid: session.sid, version: VERSION, random: b64(session.clientRandom), suites: [SUITE] };
        session.transcript.push(JSON.stringify(hello));
        this.log('tls', `-> ${peer}: ClientHello "привіт" (client random ${short(session.clientRandom)})`);
        try {
            this.transmit(peer, hello);
        } catch (e) {
            this.fail(session, (e as Error).message);
        }
        return session.ready;
    }

    override async sessionWith(peer: string): Promise<Session> {
        return this.connect(peer);
    }

    // ---------- 3. Автентифікація сервера, 4. обмін premaster ----------

    protected override async onServerHello(session: Session, hello: ServerHello): Promise<void> {
        if (session.state !== SessionState.WAIT_SERVER_HELLO) {
            return this.abort(session, 'unexpected_message: server_hello');
        }
        session.state = SessionState.VERIFYING_CERTIFICATE;
        session.transcript.push(JSON.stringify(hello));
        session.serverRandom = fromB64(hello.random);
        this.log('tls', `<- ${session.peer}: ServerHello (server random ${short(session.serverRandom)}) + certificate`);

        // Локальна перевірка: сертифікат виданий довіреним коренем і саме цьому серверу
        const local = pki.verifyCertificate(hello.certificate, this.rootPem, { expectedName: session.peer });
        if (!local.valid) return this.abort(session, `bad_certificate: ${local.reason}`);
        // Підтвердження в центрі сертифікації: сертифікат чинний і не відкликаний
        let remote: pki.CertificateCheck;
        try {
            remote = await this.verifyRemote(hello.certificate, session.peer);
        } catch (e) {
            return this.abort(session, `bad_certificate: CA is unavailable (${(e as Error).message})`);
        }
        if (!remote.valid) return this.abort(session, `bad_certificate: CA says ${remote.reason}`);
        // Поки чекали відповіді CA, сеанс могли закрити (тайм-аут, alert)
        if ((session.state as SessionState) !== SessionState.VERIFYING_CERTIFICATE) return;
        this.log('tls', `certificate of ${session.peer} is valid: CN=${local.subject}, issuer "${local.issuer}", `
            + `serial ${local.serial.slice(0, 12)}..., confirmed by CA server`);

        const premaster = Buffer.concat([Buffer.from([3, 3]), crypto.randomBytes(46)]);
        const serverKey = new crypto.X509Certificate(hello.certificate).publicKey;
        const encrypted = crypto.publicEncrypt(
            { key: serverKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
            premaster,
        );
        const exchange: KeyExchange = { t: MessageType.KEY_EXCHANGE, sid: session.sid, premaster: b64(encrypted) };
        session.transcript.push(JSON.stringify(exchange));
        this.log('tls', `-> ${session.peer}: ClientKeyExchange (premaster ${premaster.length} B encrypted with ${session.peer}'s public key, RSA-OAEP)`);
        this.transmit(session.peer, exchange);

        this.establishKeys(session, premaster);
        session.state = SessionState.WAIT_SERVER_FINISHED;
        this.sendFinished(session);
    }
}

