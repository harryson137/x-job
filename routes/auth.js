const express = require('express');
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcryptjs');
const { body, validationResult } = require('express-validator');
const db = require('../db/database');
const { generateOtpCode, hashOtpCode, verifyOtpCode, otpExpiryIso, sendSms } = require('../utils/otp');
const { signAccessToken, signRefreshToken, verifyRefreshToken, REFRESH_TTL_DAYS } = require('../utils/jwt');
const { otpRequestLimiter, otpConfirmLimiter } = require('../middleware/rateLimit');

const router = express.Router();

const PHONE_REGEX = /^\+993\d{8}$/;
const REFRESH_COOKIE_NAME = 'xjob_rt';
const isProd = process.env.NODE_ENV === 'production';

function cookieOptions() {
    return {
        httpOnly: true,          // недоступно из JS -> защита от кражи токена через XSS
        secure: isProd,          // только по HTTPS в production
        sameSite: 'strict',      // защита от CSRF
        path: '/api/auth',
        maxAge: REFRESH_TTL_DAYS * 24 * 60 * 60 * 1000,
    };
}

function publicUser(u) {
    return { id: u.id, name: u.name, phone: u.phone, email: u.email, role: u.role, avatarUrl: u.avatar_url };
}

function handleValidation(req, res) {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        res.status(400).json({ code: 'VALIDATION_ERROR', message: errors.array()[0].msg, errors: errors.array() });
        return false;
    }
    return true;
}

/** Создаёт и сохраняет пару токенов, устанавливает refresh-cookie */
function issueSession(res, user) {
    const jti = uuidv4();
    const accessToken = signAccessToken(user);
    const refreshToken = signRefreshToken(user, jti);
    const tokenHash = bcrypt.hashSync(refreshToken, 10);
    const expiresAt = new Date(Date.now() + REFRESH_TTL_DAYS * 24 * 60 * 60 * 1000).toISOString();

    db.prepare(
        'INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)'
    ).run(jti, user.id, tokenHash, expiresAt);

    res.cookie(REFRESH_COOKIE_NAME, refreshToken, cookieOptions());
    return accessToken;
}

// ==========================================
// РЕГИСТРАЦИЯ — ШАГ 1: запрос кода
// ==========================================
router.post(
    '/register/request',
    otpRequestLimiter,
    [
        body('name').trim().isLength({ min: 2, max: 100 }).withMessage('Некорректное имя'),
        body('phone').matches(PHONE_REGEX).withMessage('Неверный формат телефона'),
        body('email').trim().isEmail().normalizeEmail().withMessage('Некорректный email'),
        body('role').isIn(['seeker', 'employer']).withMessage('Некорректная роль'),
    ],
    async (req, res, next) => {
        try {
            if (!handleValidation(req, res)) return;
            const { name, phone, email, role } = req.body;

            const existing = db.prepare('SELECT id FROM users WHERE phone = ?').get(phone);
            if (existing) {
                return res.status(409).json({ code: 'PHONE_TAKEN', message: 'Этот номер уже зарегистрирован' });
            }

            const code = generateOtpCode();
            const codeHash = await hashOtpCode(code);

            db.prepare('DELETE FROM otp_codes WHERE phone = ? AND purpose = ?').run(phone, 'register');
            db.prepare(
                `INSERT INTO otp_codes (id, phone, purpose, code_hash, payload_json, expires_at)
                 VALUES (?, ?, 'register', ?, ?, ?)`
            ).run(uuidv4(), phone, codeHash, JSON.stringify({ name, phone, email, role }), otpExpiryIso());

            db.prepare('INSERT INTO otp_requests_log (id, phone, ip) VALUES (?, ?, ?)').run(uuidv4(), phone, req.ip);

            await sendSms(phone, code);
            res.json({ ok: true, message: 'Код отправлен' });
        } catch (err) {
            next(err);
        }
    }
);

// ==========================================
// РЕГИСТРАЦИЯ — ШАГ 2: подтверждение кода
// ==========================================
router.post(
    '/register/confirm',
    otpConfirmLimiter,
    [
        body('phone').matches(PHONE_REGEX).withMessage('Неверный формат телефона'),
        body('code').matches(/^\d{4}$/).withMessage('Код должен состоять из 4 цифр'),
    ],
    async (req, res, next) => {
        try {
            if (!handleValidation(req, res)) return;
            const { phone, code } = req.body;

            const record = db
                .prepare(`SELECT * FROM otp_codes WHERE phone = ? AND purpose = 'register' AND consumed = 0 ORDER BY created_at DESC LIMIT 1`)
                .get(phone);

            if (!record) {
                return res.status(400).json({ code: 'OTP_NOT_FOUND', message: 'Код не найден. Запросите новый.' });
            }
            if (new Date(record.expires_at).getTime() < Date.now()) {
                return res.status(400).json({ code: 'OTP_EXPIRED', message: 'Срок действия кода истёк. Запросите новый.' });
            }
            if (record.attempts >= record.max_attempts) {
                return res.status(429).json({ code: 'OTP_LOCKED', message: 'Превышено число попыток. Запросите новый код.' });
            }

            const valid = await verifyOtpCode(code, record.code_hash);
            if (!valid) {
                db.prepare('UPDATE otp_codes SET attempts = attempts + 1 WHERE id = ?').run(record.id);
                return res.status(400).json({ code: 'OTP_INVALID', message: 'Неверный код подтверждения' });
            }

            db.prepare('UPDATE otp_codes SET consumed = 1 WHERE id = ?').run(record.id);

            const payload = JSON.parse(record.payload_json);
            const existing = db.prepare('SELECT id FROM users WHERE phone = ?').get(phone);
            if (existing) {
                return res.status(409).json({ code: 'PHONE_TAKEN', message: 'Этот номер уже зарегистрирован' });
            }

            const userId = uuidv4();
            db.prepare(
                `INSERT INTO users (id, name, phone, email, role, avatar_url) VALUES (?, ?, ?, ?, ?, ?)`
            ).run(userId, payload.name, payload.phone, payload.email, payload.role, null);

            const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
            const accessToken = issueSession(res, user);

            res.status(201).json({ accessToken, user: publicUser(user) });
        } catch (err) {
            next(err);
        }
    }
);

// ==========================================
// ВХОД — ШАГ 1: запрос кода
// ==========================================
router.post(
    '/login/request',
    otpRequestLimiter,
    [body('phone').matches(PHONE_REGEX).withMessage('Неверный формат телефона')],
    async (req, res, next) => {
        try {
            if (!handleValidation(req, res)) return;
            const { phone } = req.body;

            const user = db.prepare('SELECT * FROM users WHERE phone = ?').get(phone);
            if (!user) {
                // Не раскрываем существование номера напрямую, но фронтенд этого приложения
                // намеренно опирается на явную ошибку — отвечаем корректным кодом без утечки лишних данных.
                return res.status(404).json({ code: 'USER_NOT_FOUND', message: 'Пользователь с таким номером не найден' });
            }
            if (!user.is_active) {
                return res.status(403).json({ code: 'ACCOUNT_DISABLED', message: 'Аккаунт заблокирован' });
            }

            const code = generateOtpCode();
            const codeHash = await hashOtpCode(code);

            db.prepare('DELETE FROM otp_codes WHERE phone = ? AND purpose = ?').run(phone, 'login');
            db.prepare(
                `INSERT INTO otp_codes (id, phone, purpose, code_hash, expires_at) VALUES (?, ?, 'login', ?, ?)`
            ).run(uuidv4(), phone, codeHash, otpExpiryIso());

            db.prepare('INSERT INTO otp_requests_log (id, phone, ip) VALUES (?, ?, ?)').run(uuidv4(), phone, req.ip);

            await sendSms(phone, code);
            res.json({ ok: true, message: 'Код отправлен' });
        } catch (err) {
            next(err);
        }
    }
);

// ==========================================
// ВХОД — ШАГ 2: подтверждение кода
// ==========================================
router.post(
    '/login/confirm',
    otpConfirmLimiter,
    [
        body('phone').matches(PHONE_REGEX).withMessage('Неверный формат телефона'),
        body('code').matches(/^\d{4}$/).withMessage('Код должен состоять из 4 цифр'),
    ],
    async (req, res, next) => {
        try {
            if (!handleValidation(req, res)) return;
            const { phone, code } = req.body;

            const record = db
                .prepare(`SELECT * FROM otp_codes WHERE phone = ? AND purpose = 'login' AND consumed = 0 ORDER BY created_at DESC LIMIT 1`)
                .get(phone);

            if (!record) return res.status(400).json({ code: 'OTP_NOT_FOUND', message: 'Код не найден. Запросите новый.' });
            if (new Date(record.expires_at).getTime() < Date.now()) {
                return res.status(400).json({ code: 'OTP_EXPIRED', message: 'Срок действия кода истёк. Запросите новый.' });
            }
            if (record.attempts >= record.max_attempts) {
                return res.status(429).json({ code: 'OTP_LOCKED', message: 'Превышено число попыток. Запросите новый код.' });
            }

            const valid = await verifyOtpCode(code, record.code_hash);
            if (!valid) {
                db.prepare('UPDATE otp_codes SET attempts = attempts + 1 WHERE id = ?').run(record.id);
                return res.status(400).json({ code: 'OTP_INVALID', message: 'Неверный код подтверждения' });
            }

            db.prepare('UPDATE otp_codes SET consumed = 1 WHERE id = ?').run(record.id);

            const user = db.prepare('SELECT * FROM users WHERE phone = ?').get(phone);
            if (!user) return res.status(404).json({ code: 'USER_NOT_FOUND', message: 'Пользователь не найден' });

            const accessToken = issueSession(res, user);
            res.json({ accessToken, user: publicUser(user) });
        } catch (err) {
            next(err);
        }
    }
);

// ==========================================
// ОБНОВЛЕНИЕ ACCESS-ТОКЕНА (по httpOnly refresh-cookie)
// ==========================================
router.post('/refresh', async (req, res, next) => {
    try {
        const token = req.cookies && req.cookies[REFRESH_COOKIE_NAME];
        if (!token) return res.status(401).json({ code: 'NO_REFRESH_TOKEN', message: 'Не авторизован' });

        let decoded;
        try {
            decoded = verifyRefreshToken(token);
        } catch {
            res.clearCookie(REFRESH_COOKIE_NAME, { path: '/api/auth' });
            return res.status(401).json({ code: 'INVALID_REFRESH', message: 'Сессия истекла' });
        }

        const stored = db.prepare('SELECT * FROM refresh_tokens WHERE id = ?').get(decoded.jti);
        if (!stored || stored.revoked) {
            res.clearCookie(REFRESH_COOKIE_NAME, { path: '/api/auth' });
            return res.status(401).json({ code: 'INVALID_REFRESH', message: 'Сессия отозвана' });
        }

        const matches = await bcrypt.compare(token, stored.token_hash);
        if (!matches) {
            // Токен не совпадает с сохранённым хэшем -> возможная попытка повторного использования украденного токена.
            // Из соображений безопасности отзываем все токены пользователя.
            db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?').run(stored.user_id);
            res.clearCookie(REFRESH_COOKIE_NAME, { path: '/api/auth' });
            return res.status(401).json({ code: 'TOKEN_REUSE_DETECTED', message: 'Обнаружена подозрительная активность. Войдите заново.' });
        }

        const user = db.prepare('SELECT * FROM users WHERE id = ?').get(stored.user_id);
        if (!user || !user.is_active) {
            return res.status(401).json({ code: 'UNAUTHORIZED', message: 'Пользователь не найден' });
        }

        // Ротация refresh-токена: отзываем старый, выдаём новый
        db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE id = ?').run(stored.id);
        const accessToken = issueSession(res, user);

        res.json({ accessToken, user: publicUser(user) });
    } catch (err) {
        next(err);
    }
});

// ==========================================
// ВЫХОД
// ==========================================
router.post('/logout', (req, res) => {
    const token = req.cookies && req.cookies[REFRESH_COOKIE_NAME];
    if (token) {
        try {
            const decoded = verifyRefreshToken(token);
            db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE id = ?').run(decoded.jti);
        } catch {
            /* токен уже недействителен — ничего страшного */
        }
    }
    res.clearCookie(REFRESH_COOKIE_NAME, { path: '/api/auth' });
    res.json({ ok: true });
});

module.exports = router;
