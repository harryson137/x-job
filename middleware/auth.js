const { verifyAccessToken } = require('../utils/jwt');
const db = require('../db/database');

/** Требует валидный access-токен в заголовке Authorization: Bearer <token> */
function requireAuth(req, res, next) {
    const header = req.headers.authorization || '';
    const [scheme, token] = header.split(' ');

    if (scheme !== 'Bearer' || !token) {
        return res.status(401).json({ code: 'UNAUTHORIZED', message: 'Требуется авторизация' });
    }

    try {
        const decoded = verifyAccessToken(token);
        const user = db.prepare('SELECT id, name, phone, email, role, avatar_url, is_active FROM users WHERE id = ?').get(decoded.sub);

        if (!user || !user.is_active) {
            return res.status(401).json({ code: 'UNAUTHORIZED', message: 'Пользователь не найден или заблокирован' });
        }

        req.user = user;
        next();
    } catch (err) {
        return res.status(401).json({ code: 'TOKEN_EXPIRED', message: 'Токен недействителен или истёк' });
    }
}

module.exports = { requireAuth };
