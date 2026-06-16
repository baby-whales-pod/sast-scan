// VULN: hardcoded credentials in TypeScript (no type annotations to match regex)
const apiKey = "sk-live-typescript-secret-key1234";
const password = "my_super_secret_db_password";
const token = "Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature";
