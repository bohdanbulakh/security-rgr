// Звернення клієнтів і серверів до центру сертифікації по HTTP
const pki = require('./pki');

function createCaClient(caUrl) {
    async function request(method, url, body) {
        const res = await fetch(`${caUrl}${url}`, {
            method,
            headers: body ? { 'content-type': 'application/json' } : {},
            body: body ? JSON.stringify(body) : undefined,
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || `CA responded ${res.status}`);
        return data;
    }

    // CA може стартувати трохи пізніше за інші процеси
    async function fetchRoot() {
        for (let attempt = 0; ; attempt++) {
            try {
                return (await request('GET', '/root')).root;
            } catch (e) {
                if (attempt >= 50) throw new Error(`CA is unavailable: ${e.message}`);
                await new Promise((resolve) => setTimeout(resolve, 200));
            }
        }
    }

    const certCache = new Map();
    // Сертифікат сервера з CA (для перевірки підписів бродкасту), перевірений коренем
    async function certificateOf(name, rootPem) {
        if (!certCache.has(name)) {
            const { cert } = await request('GET', `/certs/${encodeURIComponent(name)}`);
            const check = pki.verifyCertificate(cert, rootPem, { expectedName: name });
            if (!check.valid) throw new Error(check.reason);
            certCache.set(name, cert);
        }
        return certCache.get(name);
    }

    return {
        request,
        fetchRoot,
        certificateOf,
        enroll: (body) => request('POST', '/enroll', body),
        verify: (cert, name) => request('POST', '/verify', { cert, name }),
    };
}

module.exports = { createCaClient };
