const crypto = require('crypto');

// Токен реєстрації вузла в CA: HMAC від імені вузла на спільному секреті.
// Секрет отримують лише легітимні вузли (позасмуговий канал), тому чужий вузол
// не може попросити CA видати сертифікат на чуже ім'я.
function enrollToken(secret, name) {
    return crypto.createHmac('sha256', secret).update(name).digest('base64url');
}

function checkEnrollToken(secret, name, token) {
    const expected = Buffer.from(enrollToken(secret, name));
    const actual = Buffer.from(String(token || ''));
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

module.exports = { enrollToken, checkEnrollToken };
