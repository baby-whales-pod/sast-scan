import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class SafeCrypto {
    // Safe: SHA-256 is strong
    public static byte[] hash(String input) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(input.getBytes());
    }
}
