// VULN: string concatenation in .query() call — SQL injection
async function getUser(db, userId) {
    return db.query("SELECT * FROM users WHERE id = " + userId);
}

// VULN: template literal with user input
async function searchUser(db, name) {
    return db.execute(`SELECT * FROM users WHERE name = '${name}'`);
}
