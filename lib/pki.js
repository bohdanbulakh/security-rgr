const crypto = require('crypto');
const forge = require('node-forge');

const { pki, md } = forge;

const ORGANIZATION = 'KPI RGR Mesh';
const ROOT_NAME = 'RGR Root CA';

function generateKeyPair() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });
}

// Серійний номер X.509 - додатне ціле, тому старший біт обнуляємо
function randomSerial() {
    const bytes = crypto.randomBytes(16);
    bytes[0] &= 0x7f;
    return bytes.toString('hex');
}

function subjectAttributes(commonName) {
    return [
        { name: 'countryName', value: 'UA' },
        { name: 'organizationName', value: ORGANIZATION },
        { name: 'commonName', value: commonName },
    ];
}

function setValidity(cert, days) {
    cert.validity.notBefore = new Date(Date.now() - 60 * 1000);
    cert.validity.notAfter = new Date(Date.now() + days * 24 * 3600 * 1000);
}

// Самопідписаний кореневий сертифікат центру сертифікації
function createRootCertificate(keys, days = 365) {
    const cert = pki.createCertificate();
    cert.publicKey = pki.publicKeyFromPem(keys.publicKey);
    cert.serialNumber = randomSerial();
    setValidity(cert, days);
    const attrs = subjectAttributes(ROOT_NAME);
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.setExtensions([
        { name: 'basicConstraints', cA: true, critical: true },
        { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
        { name: 'subjectKeyIdentifier' },
    ]);
    cert.sign(pki.privateKeyFromPem(keys.privateKey), md.sha256.create());
    return pki.certificateToPem(cert);
}

// Самопідписаний сертифікат вузла - так робить вузол-зловмисник, якому CA сертифікат не видасть
function createSelfSignedCertificate(name, keys, days = 365) {
    const cert = pki.createCertificate();
    cert.publicKey = pki.publicKeyFromPem(keys.publicKey);
    cert.serialNumber = randomSerial();
    setValidity(cert, days);
    const attrs = subjectAttributes(name);
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.setExtensions([
        { name: 'basicConstraints', cA: false, critical: true },
        { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
    ]);
    cert.sign(pki.privateKeyFromPem(keys.privateKey), md.sha256.create());
    return pki.certificateToPem(cert);
}

// Запит на підпис сертифіката (CSR, PKCS#10): відкритий ключ + ім'я, підписані закритим ключем вузла
function createCsr(name, keys) {
    const csr = pki.createCertificationRequest();
    csr.publicKey = pki.publicKeyFromPem(keys.publicKey);
    csr.setSubject(subjectAttributes(name));
    csr.sign(pki.privateKeyFromPem(keys.privateKey), md.sha256.create());
    return pki.certificationRequestToPem(csr);
}

function parseCsr(csrPem) {
    const csr = pki.certificationRequestFromPem(csrPem);
    // Підпис CSR доводить, що запитувач володіє закритим ключем
    if (!csr.verify()) throw new Error('CSR signature is invalid');
    const cn = csr.subject.getField('CN');
    return { csr, commonName: cn ? cn.value : null };
}

// CA підписує CSR своїм закритим ключем і видає сертифікат вузла
function issueCertificate({ csrPem, caCertPem, caKeyPem, days = 30 }) {
    const { csr, commonName } = parseCsr(csrPem);
    const caCert = pki.certificateFromPem(caCertPem);
    const cert = pki.createCertificate();
    cert.publicKey = csr.publicKey;
    cert.serialNumber = randomSerial();
    setValidity(cert, days);
    cert.setSubject(csr.subject.attributes);
    cert.setIssuer(caCert.subject.attributes);
    cert.setExtensions([
        { name: 'basicConstraints', cA: false, critical: true },
        { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
        { name: 'extKeyUsage', serverAuth: true, clientAuth: true },
        { name: 'subjectAltName', altNames: [{ type: 2, value: commonName }] },
        { name: 'subjectKeyIdentifier' },
    ]);
    cert.sign(pki.privateKeyFromPem(caKeyPem), md.sha256.create());
    const pem = pki.certificateToPem(cert);
    return {
        pem,
        // Серійний номер у тому самому вигляді, що й під час перевірки (без ведучих нулів)
        serial: new crypto.X509Certificate(pem).serialNumber.toLowerCase(),
        commonName,
        notAfter: cert.validity.notAfter,
    };
}

function field(dn, name) {
    const match = new RegExp(`^${name}=(.*)$`, 'm').exec(dn || '');
    return match ? match[1] : null;
}

function describeCertificate(pem) {
    const cert = new crypto.X509Certificate(pem);
    return {
        subject: field(cert.subject, 'CN'),
        issuer: field(cert.issuer, 'CN'),
        serial: cert.serialNumber.toLowerCase(),
        validTo: cert.validTo,
        fingerprint: cert.fingerprint256,
    };
}

// Перевірка сертифіката вузла кореневим сертифікатом (довіреним якорем)
function verifyCertificate(certPem, rootPem, { expectedName } = {}) {
    let cert;
    try {
        cert = new crypto.X509Certificate(certPem);
    } catch {
        return { valid: false, reason: 'cannot parse certificate' };
    }
    const root = new crypto.X509Certificate(rootPem);
    const subject = field(cert.subject, 'CN');
    const issuer = field(cert.issuer, 'CN');
    const result = { subject, issuer, serial: cert.serialNumber.toLowerCase() };
    const fail = (reason) => ({ ...result, valid: false, reason });

    if (!cert.checkIssued(root)) {
        return fail(`issuer "${issuer}" is not the trusted root CA`);
    }
    if (!cert.verify(root.publicKey)) {
        return fail('signature does not match the root CA key');
    }
    const now = Date.now();
    if (now < Date.parse(cert.validFrom) || now > Date.parse(cert.validTo)) {
        return fail('certificate is expired or not yet valid');
    }
    if (cert.ca) {
        return fail('CA certificate cannot be used by a node');
    }
    if (expectedName && subject !== expectedName) {
        return fail(`certificate is issued to "${subject}", expected "${expectedName}"`);
    }
    return { ...result, valid: true };
}

module.exports = {
    ROOT_NAME,
    generateKeyPair,
    createRootCertificate,
    createSelfSignedCertificate,
    createCsr,
    parseCsr,
    issueCertificate,
    describeCertificate,
    verifyCertificate,
};
