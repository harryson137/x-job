const crypto = require('crypto');
const bcrypt = require('bcryptjs');

const ROUNDS = parseInt(process.env.BCRYPT_ROUNDS || '12', 10);
const OTP_TTL_MINUTES = 5;

/** Криптографически стойкая генерация 4-значного кода (1000-9999) */
function generateOtpCode() {
    const buf = crypto.randomInt(1000, 10000); // secure RNG, not Math.random()
    return String(buf);
}

async function hashOtpCode(code) {
    return bcrypt.hash(code, ROUNDS);
}

async function verifyOtpCode(code, hash) {
    return bcrypt.compare(code, hash);
}

function otpExpiryIso() {
    return new Date(Date.now() + OTP_TTL_MINUTES * 60 * 1000).toISOString();
}

/**
 * Абстракция SMS-провайдера. По умолчанию — вывод в консоль (только для разработки).
 * Для production подключите реального провайдера через переменные окружения
 * SMS_PROVIDER / SMS_API_URL / SMS_API_KEY.
 */
async function sendSms(phone, code) {
    const provider = process.env.SMS_PROVIDER || 'console';
    const message = `X-JOB: ваш код подтверждения — ${code}. Никому не сообщайте этот код.`;

    if (provider === 'console') {
        if (process.env.NODE_ENV === 'production') {
            console.warn('[X-JOB] ВНИМАНИЕ: SMS_PROVIDER=console в production. Настройте реального SMS-провайдера!');
        }
        console.log(`[X-JOB SMS -> ${phone}] ${message}`);
        return { ok: true, provider: 'console' };
    }

    if (provider === 'http') {
        const res = await fetch(process.env.SMS_API_URL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${process.env.SMS_API_KEY}`,
            },
            body: JSON.stringify({
                to: phone,
                sender: process.env.SMS_SENDER_NAME || 'XJOB',
                text: message,
            }),
        });
        if (!res.ok) throw new Error(`SMS provider error: ${res.status}`);
        return { ok: true, provider: 'http' };
    }

    throw new Error(`Unknown SMS_PROVIDER: ${provider}`);
}

module.exports = {
    generateOtpCode,
    hashOtpCode,
    verifyOtpCode,
    otpExpiryIso,
    sendSms,
    OTP_TTL_MINUTES,
};
