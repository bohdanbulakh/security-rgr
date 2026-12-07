import crypto from 'node:crypto';
import forge from 'node-forge';

const { pki, md } = forge;

const ORGANIZATION = 'KPI RGR Mesh';
export const ROOT_NAME = 'RGR Root CA';

// Ключі у форматі PEM
export interface KeyPair {
    publicKey: string;
    privateKey: string;
}

export interface IssuedCertificate {
    pem: string;
    serial: string;
    commonName: string | null;
    notAfter: Date;
}

export interface CertificateInfo {
    subject: string | null;
    issuer: string | null;
    serial: string;
    validTo: string;
    fingerprint: string;
}

// Результат перевірки сертифіката: підстави відмови або дані чинного сертифіката
export type CertificateCheck =
    | { valid: true; subject: string | null; issuer: string | null; serial: string }
    | { valid: false; reason: string; subject?: string | null; issuer?: string | null; serial?: string };

export function generateKeyPair(): KeyPair {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });
}

// Серійний номер X.509 - додатне ціле, тому старший біт обнуляємо
function randomSerial(): string {
    const bytes = crypto.randomBytes(16);
    bytes[0] &= 0x7f;
    return bytes.toString('hex');
}

function subjectAttributes(commonName: string): forge.pki.CertificateField[] {
    return [
        { name: 'countryName', value: 'UA' },
        { name: 'organizationName', value: ORGANIZATION },
        { name: 'commonName', value: commonName },
    ];
}

function setValidity(cert: forge.pki.Certificate, days: number): void {
    cert.validity.notBefore = new Date(Date.now() - 60 * 1000);
    cert.validity.notAfter = new Date(Date.now() + days * 24 * 3600 * 1000);
}

// Самопідписаний кореневий сертифікат центру сертифікації
export function createRootCertificate(keys: KeyPair, days = 365): string {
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
export function createSelfSignedCertificate(name: string, keys: KeyPair, days = 365): string {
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
export function createCsr(name: string, keys: KeyPair): string {
    const csr = pki.createCertificationRequest();
    csr.publicKey = pki.publicKeyFromPem(keys.publicKey);
    csr.setSubject(subjectAttributes(name));
    csr.sign(pki.privateKeyFromPem(keys.privateKey), md.sha256.create());
    return pki.certificationRequestToPem(csr);
}

export function parseCsr(csrPem: string): { csr: forge.pki.CertificateSigningRequest; commonName: string | null } {
    const csr = pki.certificationRequestFromPem(csrPem);
    // Підпис CSR доводить, що запитувач володіє закритим ключем
    if (!csr.verify()) throw new Error('CSR signature is invalid');
    const cn = csr.subject.getField('CN');
    return { csr, commonName: cn ? String(cn.value) : null };
}

// CA підписує CSR своїм закритим ключем і видає сертифікат вузла
export function issueCertificate(
    { csrPem, caCertPem, caKeyPem, days = 30 }: { csrPem: string; caCertPem: string; caKeyPem: string; days?: number },
): IssuedCertificate {
    const { csr, commonName } = parseCsr(csrPem);
    const caCert = pki.certificateFromPem(caCertPem);
    const cert = pki.createCertificate();
    cert.publicKey = csr.publicKey!;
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

function field(dn: string, name: string): string | null {
    const match = new RegExp(`^${name}=(.*)$`, 'm').exec(dn || '');
    return match ? match[1] : null;
}

export function describeCertificate(pem: string): CertificateInfo {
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
export function verifyCertificate(certPem: string, rootPem: string, { expectedName }: { expectedName?: string } = {}): CertificateCheck {
    let cert: crypto.X509Certificate;
    try {
        cert = new crypto.X509Certificate(certPem);
    } catch {
        return { valid: false, reason: 'cannot parse certificate' };
    }
    const root = new crypto.X509Certificate(rootPem);
    const subject = field(cert.subject, 'CN');
    const issuer = field(cert.issuer, 'CN');
    const result = { subject, issuer, serial: cert.serialNumber.toLowerCase() };
    const fail = (reason: string): CertificateCheck => ({ ...result, valid: false, reason });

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

