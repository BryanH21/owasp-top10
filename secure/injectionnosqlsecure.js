// OWASP A03:2021 - Injection (NoSQL) — SECURE VERSION
// Fix: Validate and cast input before querying.
// This prevents operator injection attacks like { $ne: null } or { $gt: "" }.

const { z } = require('zod');

const usernameSchema = z.string().min(1).max(64).regex(/^[a-zA-Z0-9_]+$/);

app.get('/user', (req, res) => {
    const parseResult = usernameSchema.safeParse(req.query.username);

    if (!parseResult.success) {
        return res.status(400).json({ error: 'Invalid username format' });
    }

    const safeUsername = parseResult.data;

    db.collection('users').findOne({ username: safeUsername }, (err, user) => {
        if (err) return res.status(500).json({ error: 'Server error' });
        if (!user) return res.status(404).json({ error: 'Not found' });
        res.json(user);
    });
});
