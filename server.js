require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const hpp = require('hpp');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');

const { generalLimiter } = require('./middleware/rateLimit');
const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/users');
const postRoutes = require('./routes/posts');
const favoriteRoutes = require('./routes/favorites');

const app = express();
const PORT = process.env.PORT || 4000;
const isProd = process.env.NODE_ENV === 'production';

// Сервер стоит за обратным прокси (nginx/Caddy) — нужно для корректных req.ip и Secure-cookie
app.set('trust proxy', 1);

// ==========================================
// БЕЗОПАСНОСТЬ: HTTP-заголовки
// ==========================================
app.use(helmet({
    contentSecurityPolicy: isProd ? undefined : false, // включите и настройте CSP под ваш домен для production
    crossOriginResourcePolicy: { policy: 'cross-origin' }, // разрешает <img> с /uploads на фронтенде
}));

// ==========================================
// БЕЗОПАСНОСТЬ: CORS — доступ только с разрешённых доменов
// ==========================================
const allowedOrigins = (process.env.CORS_ORIGIN || '').split(',').map((s) => s.trim()).filter(Boolean);
app.use(cors({
    origin(origin, callback) {
        if (!origin || allowedOrigins.includes(origin) || allowedOrigins.length === 0) {
            return callback(null, true);
        }
        callback(new Error('Not allowed by CORS'));
    },
    credentials: true, // необходимо для httpOnly refresh-cookie
}));

app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
app.use(hpp()); // защита от HTTP Parameter Pollution
app.use(generalLimiter);

// ==========================================
// СТАТИКА: загруженные аватары
// ==========================================
const UPLOADS_DIR = process.env.UPLOADS_DIR || './uploads';
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });
app.use('/uploads', express.static(path.resolve(UPLOADS_DIR), {
    maxAge: '7d',
    setHeaders: (res) => res.setHeader('X-Content-Type-Options', 'nosniff'),
}));

// ==========================================
// МАРШРУТЫ API
// ==========================================
app.get('/api/health', (req, res) => res.json({ ok: true, service: 'xjob-backend', time: new Date().toISOString() }));

app.use('/api/auth', authRoutes);
app.use('/api/users', userRoutes);
app.use('/api/posts', postRoutes);
app.use('/api/favorites', favoriteRoutes);

// 404
app.use('/api', (req, res) => res.status(404).json({ code: 'NOT_FOUND', message: 'Маршрут не найден' }));

// Централизованный обработчик ошибок — никогда не раскрываем внутренние детали клиенту
app.use((err, req, res, next) => {
    console.error('[X-JOB] Ошибка сервера:', err);
    if (err.message === 'Not allowed by CORS') {
        return res.status(403).json({ code: 'CORS_FORBIDDEN', message: 'Доступ запрещён' });
    }
    res.status(500).json({ code: 'INTERNAL_ERROR', message: 'Внутренняя ошибка сервера' });
});

app.listen(PORT, () => {
    console.log(`[X-JOB] Backend запущен на порту ${PORT} (${isProd ? 'production' : 'development'})`);
});
