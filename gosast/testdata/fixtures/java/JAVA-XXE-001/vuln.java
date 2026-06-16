import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;

public class VulnerableXML {
    // VULN: default DocumentBuilderFactory allows XXE
    public static void parseXML() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // Missing: factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        factory.newDocumentBuilder();
    }

    // VULN: SAXParserFactory also vulnerable by default
    public static void parseSAX() throws Exception {
        SAXParserFactory factory = SAXParserFactory.newInstance();
        factory.newSAXParser();
    }
}
