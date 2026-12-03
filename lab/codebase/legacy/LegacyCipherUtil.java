import javax.crypto.Cipher;
import java.security.MessageDigest;

public class LegacyCipherUtil {
    public static byte[] weakHash(byte[] input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(input);
    }

    public static Cipher aesEcbCipher() throws Exception {
        // ECB leaks structure across blocks -- flagged by every crypto review since forever.
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    public static Cipher desCipher() throws Exception {
        return Cipher.getInstance("DES/CBC/PKCS5Padding");
    }
}
