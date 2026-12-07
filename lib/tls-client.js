// TLS-клієнт: ініціює рукостискання, перевіряє сертифікат сервера довіреним
// кореневим сертифікатом і в центрі сертифікації, генерує premaster.
// Власного сертифіката і закритого ключа клієнт не має.
const crypto = require('crypto');
const pki = require('./pki');
const {
    TlsEndpoint, TlsError, VERSION, SUITE, b64, fromB64, short,
} = require('./tls-common');

class TlsClient extends TlsEndpoint {
    constructor({ rootPem, verifyRemote, ...options }) {
        super(options);
        this.rootPem = rootPem;
        this.verifyRemote = verifyRemote;
    }

    // ---------- 1. Клієнт ініціює рукостискання ----------

    connect(peer) {
        if (peer === this.id) return Promise.reject(new TlsError('cannot connect to itself'));
        const existing = this.byPeer.get(peer);
        if (existing) return existing.ready;
        const session = this.newSession({
            sid: crypto.randomBytes(8).toString('hex'),
            peer,
            role: 'client',
            state: 'wait_server_hello',
            clientRandom: crypto.randomBytes(32),
        });
        const hello = { t: 'client_hello', sid: session.sid, version: VERSION, random: b64(session.clientRandom), suites: [SUITE] };
        session.transcript.push(JSON.stringify(hello));
        this.log('tls', `-> ${peer}: ClientHello "привіт" (client random ${short(session.clientRandom)})`);
        try {
            this.transmit(peer, hello);
        } catch (e) {
            this.fail(session, e.message);
        }
        return session.ready;
    }

    async sessionWith(peer) {
        return this.connect(peer);
    }

    // ---------- 3. Автентифікація сервера, 4. обмін premaster ----------

    async onServerHello(session, hello) {
        if (session.state !== 'wait_server_hello') {
            return this.abort(session, 'unexpected_message: server_hello');
        }
        session.state = 'verifying_certificate';
        session.transcript.push(JSON.stringify(hello));
        session.serverRandom = fromB64(hello.random);
        this.log('tls', `<- ${session.peer}: ServerHello (server random ${short(session.serverRandom)}) + certificate`);

        // Локальна перевірка: сертифікат виданий довіреним коренем і саме цьому серверу
        const local = pki.verifyCertificate(hello.certificate, this.rootPem, { expectedName: session.peer });
        if (!local.valid) return this.abort(session, `bad_certificate: ${local.reason}`);
        // Підтвердження в центрі сертифікації: сертифікат чинний і не відкликаний
        let remote;
        try {
            remote = await this.verifyRemote(hello.certificate, session.peer);
        } catch (e) {
            return this.abort(session, `bad_certificate: CA is unavailable (${e.message})`);
        }
        if (!remote.valid) return this.abort(session, `bad_certificate: CA says ${remote.reason}`);
        if (session.state !== 'verifying_certificate') return;
        this.log('tls', `certificate of ${session.peer} is valid: CN=${local.subject}, issuer "${local.issuer}", `
            + `serial ${local.serial.slice(0, 12)}..., confirmed by CA server`);

        const premaster = Buffer.concat([Buffer.from([3, 3]), crypto.randomBytes(46)]);
        const serverKey = new crypto.X509Certificate(hello.certificate).publicKey;
        const encrypted = crypto.publicEncrypt(
            { key: serverKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
            premaster,
        );
        const exchange = { t: 'key_exchange', sid: session.sid, premaster: b64(encrypted) };
        session.transcript.push(JSON.stringify(exchange));
        this.log('tls', `-> ${session.peer}: ClientKeyExchange (premaster ${premaster.length} B encrypted with ${session.peer}'s public key, RSA-OAEP)`);
        this.transmit(session.peer, exchange);

        this.establishKeys(session, premaster);
        session.state = 'wait_server_finished';
        this.sendFinished(session);
    }
}

module.exports = { TlsClient };
