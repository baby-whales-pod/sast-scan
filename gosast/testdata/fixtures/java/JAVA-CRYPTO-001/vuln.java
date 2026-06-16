import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class VulnerableCrypto {
    // VULN: MD5 is cryptographically broken
    public static byte[] hashMD5(String input) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("MD5").digest(input.getBytes());
    }

    // VULN: SHA-1 is also broken
    public static byte[] hashSHA1(String input) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-1").digest(input.getBytes());
    }
}
