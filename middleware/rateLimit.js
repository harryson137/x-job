const rateLimit = require('express-rate-limit');

/** Общий лимит на все запросы к API — базовая защита от DDoS/сканирования */
const generalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 300,
    standardHeaders: true,
    legacyHeaders: false,
    message: { code: 'RATE_LIMITED', message: 'Слишком много запросов. Попробуйте позже.' },
});

/** Строгий лимит на запрос OTP-кода (защита от спама SMS и перебора номеров) */
const otpRequestLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => `${req.ip}:${(req.body && req.body.phone) || 'unknown'}`,
    message: { code: 'OTP_RATE_LIMITED', message: 'Слишком много запросов кода. Подождите 15 минут.' },
});

/** Строгий лимит на попытки ввода кода (защита от перебора 4-значного OTP) */
const otpConfirmLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => `${req.ip}:${(req.body && req.body.phone) || 'unknown'}`,
    message: { code: 'OTP_RATE_LIMITED', message: 'Слишком много попыток. Подождите 15 минут.' },
});

/** Лимит на загрузку файлов */
const uploadLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    limit: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: { code: 'RATE_LIMITED', message: 'Слишком много загрузок. Попробуйте позже.' },
});

module.exports = { generalLimiter, otpRequestLimiter, otpConfirmLimiter, uploadLimiter };
