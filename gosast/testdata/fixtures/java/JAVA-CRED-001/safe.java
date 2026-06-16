public class SafeConfig {
    // Safe: credentials from environment
    private static final String password = System.getenv("DB_PASSWORD");
    private static final String apikey = System.getenv("API_KEY");
}
