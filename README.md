# OWASP Top 10 – Security Vulnerability Analysis

## A01:2021 – Broken Access Control

**Flaw:** The route accepts a userId from the URL and queries the database without checking who is making the request. Any user can enumerate other users' data by changing the ID in the path. This is a classic Insecure Direct Object Reference (IDOR) vulnerability.

**Fix:** Add authentication middleware that reads the session. Before returning data, compare the session user to the requested ID and deny with 403 if they don't match and the caller isn't an admin.

**Reference:** https://owasp.org/Top10/A01_2021-Broken_Access_Control/

---

## A02:2021 – Cryptographic Failures

**Flaw:** MD5 and SHA-1 are general-purpose hash functions, not password hashes. They are extremely fast, have no salt, and identical passwords produce identical digests — making rainbow table attacks trivial.

**Fix:** Use BCrypt, which generates a unique random salt per hash automatically, embeds it in the output, and uses a configurable work factor that can be increased as hardware improves.

**Reference:** https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

---

## A03:2021 – Injection

**Flaw (SQL):** String concatenation of user input into a SQL query allows an attacker to break out of the string literal and inject arbitrary SQL. Input like ' OR '1'='1 returns all rows.

**Flaw (NoSQL):** If req.query.username is not cast to a string, an attacker can send ?username[$ne]=x and MongoDB interprets $ne as a query operator, bypassing username matching entirely.

**Fix (SQL):** Use PreparedStatement with a ? placeholder. The driver sends the query and data separately — input is never interpreted as SQL syntax.

**Fix (NoSQL):** Validate and cast input with a schema library like Zod before querying. Reject anything that does not conform before touching the database.

**Reference:** https://owasp.org/Top10/A03_2021-Injection/

---

## A04:2021 – Insecure Design

**Flaw:** The reset endpoint accepts an email and new password then changes it immediately with no identity verification. An attacker who knows someone's email can silently take over their account.

**Fix:** Implement a two-phase flow. Phase 1 generates a cryptographically random token, stores only its SHA-256 hash with an expiry, and emails the raw token to the user. Phase 2 accepts the token, recomputes its hash, checks expiry, and only then allows the password change.

**Reference:** https://owasp.org/Top10/A04_2021-Insecure_Design/

---

## A08:2021 – Software and Data Integrity Failures

**Flaw:** Loading a script from a CDN with no integrity check means the browser executes whatever that CDN serves. If the CDN is compromised, arbitrary JavaScript runs in every user's browser.

**Fix:** Add a Subresource Integrity (SRI) attribute with the SHA-384 hash of the expected file. The browser verifies the hash before executing the script and rejects it if it doesn't match.

**Reference:** https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/

---

## A10:2021 – Server-Side Request Forgery (SSRF)

**Flaw:** The server fetches a URL provided directly by the user with no restrictions. An attacker can target the AWS metadata endpoint, internal APIs, or other hosts inside the private network.

**Fix:** Validate the URL against a strict allowlist of permitted schemes (HTTPS only) and hostnames before making any request. Disable redirects to prevent an allowlisted URL from bouncing to an internal address.

**Reference:** https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/

---

## A07:2021 – Identification and Authentication Failures

**Flaw:** Comparing plaintext input directly to a stored password implies passwords are stored in plaintext. This is catastrophic on a database breach. String.equals() also short-circuits on the first mismatched character, leaking timing information.

**Fix:** Store BCrypt hashes, never plaintext. Use BCryptPasswordEncoder.matches(), which is constant-time regardless of where the mismatch occurs, eliminating timing side-channels.

**Reference:** https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
