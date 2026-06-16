// VULN: template literal with user input in SQL
async function findUser(db: any, name: string): Promise<any> {
    return db.query(`SELECT * FROM users WHERE name = '${name}'`);
}

async function deleteUser(db: any, id: string): Promise<any> {
    return db.execute(`DELETE FROM users WHERE id = ${id}`);
}
