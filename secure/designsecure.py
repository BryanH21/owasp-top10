# OWASP A04:2021 - Insecure Design — SECURE VERSION
# Fix: Implement a proper token-based password reset flow.
# Step 1: Generate a secure time-limited token and email it to the user.
# Step 2: A separate endpoint validates the token before allowing the password change.

import secrets
import hashlib
from datetime import datetime, timedelta
from flask import request, jsonify, abort

@app.route('/reset-password/request', methods=['POST'])
def request_password_reset():
    email = request.form.get('email', '').strip()
    user = User.query.filter_by(email=email).first()

    # Always return the same response to prevent email enumeration
    if user:
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        expires_at = datetime.utcnow() + timedelta(hours=1)

        # Store only the hash, not the raw token
        user.reset_token_hash = token_hash
        user.reset_token_expires = expires_at
        db.session.commit()

        send_reset_email(user.email, raw_token)

    return jsonify({'message': 'If that email exists, a reset link has been sent.'})


@app.route('/reset-password/confirm', methods=['POST'])
def confirm_password_reset():
    raw_token = request.form.get('token', '')
    new_password = request.form.get('new_password', '')

    if len(new_password) < 12:
        return jsonify({'error': 'Password must be at least 12 characters'}), 400

    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    user = User.query.filter_by(reset_token_hash=token_hash).first()

    if not user or user.reset_token_expires < datetime.utcnow():
        abort(400)

    user.password = hash_password(new_password)
    user.reset_token_hash = None
    user.reset_token_expires = None
    db.session.commit()

    return jsonify({'message': 'Password updated successfully'})
