const express = require('express');
const { v4: uuidv4 } = require('uuid');
const { body, query, param, validationResult } = require('express-validator');
const db = require('../db/database');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

function mapPost(row) {
    return {
        id: row.id,
        userId: row.user_id,
        role: row.role,
        category: row.category,
        title: row.title,
        salary: row.salary,
        jobType: row.job_type,
        experience: row.experience,
        location: row.location,
        desc: row.description,
        createdAt: row.created_at,
        user: {
            id: row.user_id,
            name: row.user_name,
            email: row.user_email,
            phone: row.user_phone,
            avatarUrl: row.user_avatar,
        },
    };
}

const SELECT_POSTS = `
    SELECT p.*, u.name AS user_name, u.email AS user_email, u.phone AS user_phone, u.avatar_url AS user_avatar
    FROM posts p
    JOIN users u ON u.id = p.user_id
`;

// ==========================================
// СПИСОК ОБЪЯВЛЕНИЙ (публично, с пагинацией/фильтрами)
// ==========================================
router.get(
    '/',
    [
        query('limit').optional().isInt({ min: 1, max: 100 }).toInt(),
        query('offset').optional().isInt({ min: 0 }).toInt(),
        query('category').optional().trim(),
        query('role').optional().isIn(['seeker', 'employer']),
        query('search').optional().trim().isLength({ max: 200 }),
    ],
    (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) return res.status(400).json({ code: 'VALIDATION_ERROR', message: errors.array()[0].msg });

        const limit = req.query.limit || 50;
        const offset = req.query.offset || 0;
        const conditions = [];
        const params = [];

        if (req.query.category && req.query.category !== 'Все категории') {
            conditions.push('p.category = ?');
            params.push(req.query.category);
        }
        if (req.query.role) {
            conditions.push('p.role = ?');
            params.push(req.query.role);
        }
        if (req.query.search) {
            conditions.push('(p.title LIKE ? OR p.description LIKE ?)');
            const like = `%${req.query.search}%`;
            params.push(like, like);
        }

        const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
        const rows = db
            .prepare(`${SELECT_POSTS} ${where} ORDER BY p.created_at DESC LIMIT ? OFFSET ?`)
            .all(...params, limit, offset);
        const total = db.prepare(`SELECT COUNT(*) AS c FROM posts p ${where}`).get(...params).c;

        res.json({ items: rows.map(mapPost), total, limit, offset });
    }
);

router.get('/:id', [param('id').isString()], (req, res) => {
    const row = db.prepare(`${SELECT_POSTS} WHERE p.id = ?`).get(req.params.id);
    if (!row) return res.status(404).json({ code: 'NOT_FOUND', message: 'Объявление не найдено' });
    res.json(mapPost(row));
});

// ==========================================
// СОЗДАНИЕ ОБЪЯВЛЕНИЯ
// ==========================================
router.post(
    '/',
    requireAuth,
    [
        body('category').trim().notEmpty().isLength({ max: 100 }),
        body('title').trim().notEmpty().isLength({ max: 200 }),
        body('salary').isFloat({ min: 0, max: 10000000 }).toFloat(),
        body('jobType').optional().trim().isLength({ max: 100 }),
        body('experience').optional().trim().isLength({ max: 100 }),
        body('location').optional().trim().isLength({ max: 100 }),
        body('desc').trim().notEmpty().isLength({ max: 3000 }),
    ],
    (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) return res.status(400).json({ code: 'VALIDATION_ERROR', message: errors.array()[0].msg });

        const id = uuidv4();
        const { category, title, salary, jobType, experience, location, desc } = req.body;

        db.prepare(
            `INSERT INTO posts (id, user_id, role, category, title, salary, job_type, experience, location, description)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(id, req.user.id, req.user.role, category, title, salary, jobType || null, experience || null, location || null, desc);

        const row = db.prepare(`${SELECT_POSTS} WHERE p.id = ?`).get(id);
        res.status(201).json(mapPost(row));
    }
);

// ==========================================
// ОБНОВЛЕНИЕ ОБЪЯВЛЕНИЯ (только владелец)
// ==========================================
router.patch(
    '/:id',
    requireAuth,
    [
        body('category').optional().trim().isLength({ max: 100 }),
        body('title').optional().trim().isLength({ max: 200 }),
        body('salary').optional().isFloat({ min: 0, max: 10000000 }).toFloat(),
        body('jobType').optional().trim().isLength({ max: 100 }),
        body('experience').optional().trim().isLength({ max: 100 }),
        body('location').optional().trim().isLength({ max: 100 }),
        body('desc').optional().trim().isLength({ max: 3000 }),
    ],
    (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) return res.status(400).json({ code: 'VALIDATION_ERROR', message: errors.array()[0].msg });

        const existing = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
        if (!existing) return res.status(404).json({ code: 'NOT_FOUND', message: 'Объявление не найдено' });
        if (existing.user_id !== req.user.id) {
            return res.status(403).json({ code: 'FORBIDDEN', message: 'Вы можете редактировать только свои объявления' });
        }

        const map = { category: 'category', title: 'title', salary: 'salary', jobType: 'job_type', experience: 'experience', location: 'location', desc: 'description' };
        const fields = [];
        const values = [];
        for (const [key, col] of Object.entries(map)) {
            if (req.body[key] !== undefined) { fields.push(`${col} = ?`); values.push(req.body[key]); }
        }
        if (fields.length === 0) return res.json(mapPost(db.prepare(`${SELECT_POSTS} WHERE p.id = ?`).get(req.params.id)));

        fields.push("updated_at = datetime('now')");
        values.push(req.params.id);
        db.prepare(`UPDATE posts SET ${fields.join(', ')} WHERE id = ?`).run(...values);

        res.json(mapPost(db.prepare(`${SELECT_POSTS} WHERE p.id = ?`).get(req.params.id)));
    }
);

// ==========================================
// УДАЛЕНИЕ ОБЪЯВЛЕНИЯ (только владелец)
// ==========================================
router.delete('/:id', requireAuth, (req, res) => {
    const existing = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
    if (!existing) return res.status(404).json({ code: 'NOT_FOUND', message: 'Объявление не найдено' });
    if (existing.user_id !== req.user.id) {
        return res.status(403).json({ code: 'FORBIDDEN', message: 'Вы можете удалять только свои объявления' });
    }

    db.prepare('DELETE FROM posts WHERE id = ?').run(req.params.id);
    db.prepare('DELETE FROM favorites WHERE post_id = ?').run(req.params.id);
    res.json({ ok: true });
});

module.exports = router;
