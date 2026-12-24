// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import DOMPurify from 'dompurify';

export function Safe({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
