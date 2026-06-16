// Safe: XML parsing with a pre-configured, security-hardened DocumentBuilder.
// The builder should have disallow-doctype-decl and external entity features disabled.
import org.w3c.dom.Document;

public class SafeXML {
    private final javax.xml.parsers.DocumentBuilder builder;

    public SafeXML(javax.xml.parsers.DocumentBuilder secureBuilder) {
        // Expect caller to have disabled external entities before passing builder in
        this.builder = secureBuilder;
    }

    public Document parse(java.io.InputStream in) throws Exception {
        return builder.parse(in);
    }
}
