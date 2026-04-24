// OWASP A02:2021 - Cryptographic Failures — SECURE VERSION
// Fix: Use BCrypt instead of MD5 or SHA-1.
// BCrypt is intentionally slow, automatically salts each hash,
// and is resistant to GPU-based brute-force attacks.

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

public class PasswordService {
    private static final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    public String hashPassword(String password) {
        return encoder.encode(password);
    }

    public boolean verifyPassword(String rawPassword, String storedHash) {
        return encoder.matches(rawPassword, storedHash);
    }
}
