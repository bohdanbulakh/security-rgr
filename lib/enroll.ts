import crypto from 'node:crypto';

// Токен реєстрації вузла в CA: HMAC від імені вузла на спільному секреті.
// Секрет отримують лише легітимні вузли (позасмуговий канал), тому чужий вузол
// не може попросити CA видати сертифікат на чуже ім'я.
export function enrollToken(secret: string, name: string): string {
    return crypto.createHmac('sha256', secret).update(name).digest('base64url');
}

export function checkEnrollToken(secret: string, name: string, token: unknown): boolean {
    const expected = Buffer.from(enrollToken(secret, name));
    const actual = Buffer.from(String(token || ''));
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}
