// Звернення клієнтів і серверів до центру сертифікації по HTTP
import * as pki from './pki.js';

export interface EnrollRequest {
    name: string;
    token: string;
    csr: string;
}

export function createCaClient(caUrl: string) {
    async function request<T>(method: string, url: string, body?: unknown): Promise<T> {
        const res = await fetch(`${caUrl}${url}`, {
            method,
            headers: body ? { 'content-type': 'application/json' } : {},
            body: body ? JSON.stringify(body) : undefined,
        });
        const data = await res.json() as T & { error?: string };
        if (!res.ok) throw new Error(data.error || `CA responded ${res.status}`);
        return data;
    }

    // CA може стартувати трохи пізніше за інші процеси
    async function fetchRoot(): Promise<string> {
        for (let attempt = 0; ; attempt++) {
            try {
                return (await request<{ root: string }>('GET', '/root')).root;
            } catch (e) {
                if (attempt >= 50) throw new Error(`CA is unavailable: ${(e as Error).message}`);
                await new Promise((resolve) => setTimeout(resolve, 200));
            }
        }
    }

    const certCache = new Map<string, string>();
    // Сертифікат сервера з CA (для перевірки підписів бродкасту), перевірений коренем
    async function certificateOf(name: string, rootPem: string): Promise<string> {
        let cert = certCache.get(name);
        if (!cert) {
            ({ cert } = await request<{ cert: string }>('GET', `/certs/${encodeURIComponent(name)}`));
            const check = pki.verifyCertificate(cert, rootPem, { expectedName: name });
            if (!check.valid) throw new Error(check.reason);
            certCache.set(name, cert);
        }
        return cert;
    }

    return {
        request,
        fetchRoot,
        certificateOf,
        enroll: (body: EnrollRequest) => request<{ cert: string }>('POST', '/enroll', body),
        verify: (cert: string, name: string) => request<pki.CertificateCheck>('POST', '/verify', { cert, name }),
    };
}

export type CaClient = ReturnType<typeof createCaClient>;
