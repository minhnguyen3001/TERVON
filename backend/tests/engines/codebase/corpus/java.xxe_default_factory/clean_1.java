// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import javax.xml.parsers.*;
import org.w3c.dom.Document;

class Reader {
    Document read(java.io.InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(in);
    }
}
