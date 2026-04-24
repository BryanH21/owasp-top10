// OWASP A01:2021 - Broken Access Control — SECURE VERSION
// Fix: Verify the requesting user's session and enforce that they can only
// access their own profile (or are an admin).

const requireAuth = (req, res, next) => {
    if (!req.session || !req.session.userId) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    next();
};

app.get('/profile/:userId', requireAuth, (req, res) => {
    const requestedId = req.params.userId;
    const sessionUserId = req.session.userId;
    const isAdmin = req.session.role === 'admin';

    if (requestedId !== sessionUserId && !isAdmin) {
        return res.status(403).json({ error: 'Forbidden' });
    }

    User.findById(requestedId, (err, user) => {
        if (err) return res.status(500).send('Server error');
        if (!user) return res.status(404).json({ error: 'Not found' });
        res.json(user);
    });
});
