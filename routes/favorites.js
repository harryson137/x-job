const express = require('express');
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
        user: {
            id: row.user_id,
            name: row.user_name,
            email: row.user_email,
            phone: row.user_phone,
            avatarUrl: row.user_avatar,
        },
    };
}

router.get('/', requireAuth, (req, res) => {
    const rows = db
        .prepare(
            `SELECT p.*, u.name AS user_name, u.email AS user_email, u.phone AS user_phone, u.avatar_url AS user_avatar
             FROM favorites f
             JOIN posts p ON p.id = f.post_id
             JOIN users u ON u.id = p.user_id
             WHERE f.user_id = ?
             ORDER BY f.created_at DESC`
        )
        .all(req.user.id);
    res.json(rows.map(mapPost));
});

router.post('/:postId', requireAuth, (req, res) => {
    const post = db.prepare('SELECT id FROM posts WHERE id = ?').get(req.params.postId);
    if (!post) return res.status(404).json({ code: 'NOT_FOUND', message: 'Объявление не найдено' });

    db.prepare('INSERT OR IGNORE INTO favorites (user_id, post_id) VALUES (?, ?)').run(req.user.id, req.params.postId);
    res.status(201).json({ ok: true });
});

router.delete('/:postId', requireAuth, (req, res) => {
    db.prepare('DELETE FROM favorites WHERE user_id = ? AND post_id = ?').run(req.user.id, req.params.postId);
    res.json({ ok: true });
});

module.exports = router;
