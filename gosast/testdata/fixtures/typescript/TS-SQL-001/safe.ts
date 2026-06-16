// Safe: parameterized query
async function findUser(db: any, name: string): Promise<any> {
    return db.query("SELECT * FROM users WHERE name = ?", [name]);
}
