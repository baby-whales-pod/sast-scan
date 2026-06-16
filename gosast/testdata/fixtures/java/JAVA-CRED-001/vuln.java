public class VulnerableConfig {
    // VULN: hardcoded credentials
    private static final String password = "super_secret_db_password";
    private static final String apikey = "live_api_key_abc123";
    private static final String token = "Bearer eyJhbGciOiJIUzI1NiJ9.test";
}
