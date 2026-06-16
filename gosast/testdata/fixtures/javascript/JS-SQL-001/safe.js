// Safe: parameterized query
async function getUser(db, userId) {
    return db.query("SELECT * FROM users WHERE id = ?", [userId]);
}
