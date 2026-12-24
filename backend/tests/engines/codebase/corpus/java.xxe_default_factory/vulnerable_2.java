// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import javax.xml.parsers.*;
import org.xml.sax.helpers.DefaultHandler;

class Reader {
    void read(java.io.InputStream in, DefaultHandler h) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        spf.newSAXParser().parse(in, h);
    }
}
