// Підпис бродкасту: сервер підписує повідомлення своїм закритим ключем (RSA-PSS),
// отримувачі перевіряють підпис сертифікатом відправника, виданим CA
import crypto from 'node:crypto';
import type { CaClient } from './ca-client.js';
import type { Log } from './log.js';
import type { BroadcastBody, BroadcastPacket } from './protocol.js';

function payload(src: string, text: string, ts: number): Buffer {
    return Buffer.from(JSON.stringify({ src, text, ts }));
}

export function sign(src: string, text: string, privateKey: crypto.KeyObject): BroadcastBody {
    const ts = Date.now();
    const signature = crypto.sign('sha256', payload(src, text, ts), {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    }).toString('base64');
    return { text, ts, signature };
}

// Повідомлення з мережі на кінцевому вузлі: перевірити підпис і записати в лог
export async function receive(packet: BroadcastPacket, { ca, rootPem, log }: { ca: CaClient; rootPem: string; log: Log }): Promise<void> {
    const { text, ts, signature } = packet.body;
    try {
        const cert = await ca.certificateOf(packet.src, rootPem);
        const ok = crypto.verify(
            'sha256',
            payload(packet.src, text, ts),
            { key: new crypto.X509Certificate(cert).publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING },
            Buffer.from(signature, 'base64'),
        );
        log('bcast', `message from ${packet.src} (router ${packet.origin}, ${packet.hops} hop(s)): "${text}" `
            + `(signature ${ok ? 'valid' : 'INVALID'})`);
    } catch (e) {
        log('bcast', `message from ${packet.src}: "${text}" (cannot verify sender: ${(e as Error).message})`);
    }
}
