// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import javax.xml.stream.*;

class Reader {
    XMLStreamReader read(java.io.InputStream in) throws Exception {
        XMLInputFactory xif = XMLInputFactory.newInstance();
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        return xif.createXMLStreamReader(in);
    }
}
