// OWASP A07:2021 - Identification and Authentication Failures — SECURE VERSION
// Fix: Use BCrypt's constant-time matches() to compare input against a stored hash.
// Passwords must be stored as BCrypt hashes — never plaintext.
// BCryptPasswordEncoder.matches() does not short-circuit, preventing timing attacks.

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

public class AuthService {
    private static final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    public boolean authenticate(String inputPassword, String storedHash) {
        // matches() is constant-time regardless of where the mismatch occurs.
        // storedHash is a BCrypt hash string, never a plaintext password.
        return encoder.matches(inputPassword, storedHash);
    }

    public String hashPassword(String rawPassword) {
        // Call this when registering a new user or changing a password.
        // BCrypt embeds a unique salt in every output — no separate salt storage needed.
        return encoder.encode(rawPassword);
    }
}
