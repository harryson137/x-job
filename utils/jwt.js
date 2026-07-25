const jwt = require('jsonwebtoken');

const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET;
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
const ACCESS_TTL = process.env.ACCESS_TOKEN_TTL || '15m';
const REFRESH_TTL_DAYS = parseInt(process.env.REFRESH_TOKEN_TTL_DAYS || '30', 10);

if (!ACCESS_SECRET || ACCESS_SECRET.startsWith('CHANGE_ME') || !REFRESH_SECRET || REFRESH_SECRET.startsWith('CHANGE_ME')) {
    // Отказ от запуска с небезопасными секретами по умолчанию — критично для защиты токенов
    console.error('[X-JOB] КРИТИЧЕСКАЯ ОШИБКА: JWT_ACCESS_SECRET / JWT_REFRESH_SECRET не заданы в .env. Сервер остановлен.');
    process.exit(1);
}

function signAccessToken(user) {
    return jwt.sign(
        { sub: user.id, role: user.role, typ: 'access' },
        ACCESS_SECRET,
        { expiresIn: ACCESS_TTL, issuer: 'xjob-api' }
    );
}

function verifyAccessToken(token) {
    const decoded = jwt.verify(token, ACCESS_SECRET, { issuer: 'xjob-api' });
    if (decoded.typ !== 'access') throw new Error('Invalid token type');
    return decoded;
}

function signRefreshToken(user, jti) {
    return jwt.sign(
        { sub: user.id, jti, typ: 'refresh' },
        REFRESH_SECRET,
        { expiresIn: `${REFRESH_TTL_DAYS}d`, issuer: 'xjob-api' }
    );
}

function verifyRefreshToken(token) {
    const decoded = jwt.verify(token, REFRESH_SECRET, { issuer: 'xjob-api' });
    if (decoded.typ !== 'refresh') throw new Error('Invalid token type');
    return decoded;
}

module.exports = {
    signAccessToken,
    verifyAccessToken,
    signRefreshToken,
    verifyRefreshToken,
    REFRESH_TTL_DAYS,
};
