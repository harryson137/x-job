const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const sharp = require('sharp');
const { body, validationResult } = require('express-validator');
const db = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { uploadLimiter } = require('../middleware/rateLimit');

const router = express.Router();

const UPLOADS_DIR = process.env.UPLOADS_DIR || './uploads';
const AVATARS_DIR = path.join(UPLOADS_DIR, 'avatars');
if (!fs.existsSync(AVATARS_DIR)) fs.mkdirSync(AVATARS_DIR, { recursive: true });

// multer: держим файл в памяти, проверяем и перекодируем через sharp —
// это защищает от вредоносных/поддельных файлов, замаскированных под изображения
// (magic-byte spoofing, встроенные скрипты в SVG/EXIF и т.п.)
const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 5 * 1024 * 1024 }, // 5MB
    fileFilter: (req, file, cb) => {
        const allowed = ['image/jpeg', 'image/png', 'image/webp'];
        if (!allowed.includes(file.mimetype)) {
            return cb(new Error('UNSUPPORTED_FILE_TYPE'));
        }
        cb(null, true);
    },
});

function publicUser(u) {
    return { id: u.id, name: u.name, phone: u.phone, email: u.email, role: u.role, avatarUrl: u.avatar_url };
}

router.get('/me', requireAuth, (req, res) => {
    res.json(publicUser(req.user));
});

router.patch(
    '/me',
    requireAuth,
    [
        body('name').optional().trim().isLength({ min: 2, max: 100 }),
        body('email').optional().trim().isEmail().normalizeEmail(),
    ],
    (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ code: 'VALIDATION_ERROR', message: errors.array()[0].msg });
        }

        const fields = [];
        const values = [];
        if (req.body.name !== undefined) { fields.push('name = ?'); values.push(req.body.name); }
        if (req.body.email !== undefined) { fields.push('email = ?'); values.push(req.body.email); }

        if (fields.length === 0) return res.json(publicUser(req.user));

        fields.push("updated_at = datetime('now')");
        values.push(req.user.id);
        db.prepare(`UPDATE users SET ${fields.join(', ')} WHERE id = ?`).run(...values);

        // Держим отображаемое имя/почту в старых постах пользователя в актуальном виде
        if (req.body.name !== undefined) {
            db.prepare('UPDATE posts SET updated_at = updated_at WHERE user_id = ?').run(req.user.id);
        }

        const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
        res.json(publicUser(updated));
    }
);

router.post('/me/avatar', requireAuth, uploadLimiter, (req, res) => {
    upload.single('avatar')(req, res, async (err) => {
        if (err) {
            const message = err.message === 'UNSUPPORTED_FILE_TYPE'
                ? 'Разрешены только изображения JPEG, PNG или WebP'
                : 'Файл слишком большой (максимум 5MB)';
            return res.status(400).json({ code: 'UPLOAD_ERROR', message });
        }
        if (!req.file) {
            return res.status(400).json({ code: 'NO_FILE', message: 'Файл не передан' });
        }

        try {
            // Перекодируем и ресайзим на сервере — исходные байты пользователя никогда не сохраняются как есть
            const filename = `${crypto.randomUUID()}.webp`;
            const outPath = path.join(AVATARS_DIR, filename);

            await sharp(req.file.buffer)
                .rotate()
                .resize(512, 512, { fit: 'cover' })
                .webp({ quality: 85 })
                .toFile(outPath);

            const avatarUrl = `/uploads/avatars/${filename}`;

            // Удаляем предыдущий аватар пользователя, если он был локально загружен
            const prev = db.prepare('SELECT avatar_url FROM users WHERE id = ?').get(req.user.id);
            db.prepare("UPDATE users SET avatar_url = ?, updated_at = datetime('now') WHERE id = ?").run(avatarUrl, req.user.id);

            if (prev && prev.avatar_url && prev.avatar_url.startsWith('/uploads/avatars/')) {
                const oldPath = path.join(UPLOADS_DIR, 'avatars', path.basename(prev.avatar_url));
                fs.unlink(oldPath, () => {});
            }

            res.json({ avatarUrl });
        } catch (e) {
            res.status(400).json({ code: 'UPLOAD_ERROR', message: 'Не удалось обработать изображение' });
        }
    });
});

module.exports = router;
