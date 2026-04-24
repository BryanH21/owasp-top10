// OWASP A03:2021 - Injection — SECURE VERSION (Java SQL)
// Fix: Use PreparedStatement with parameterized queries.
// The database driver treats user input as data, never as executable SQL syntax.
// No amount of SQL metacharacters in the input can alter the query structure.

String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = ?";

try (PreparedStatement pstmt = connection.prepareStatement(query)) {
    pstmt.setString(1, username);
    ResultSet rs = pstmt.executeQuery();
    // process results
} catch (SQLException e) {
    logger.error("Database error", e);
    response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
}
