// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import { marked } from 'marked';

export function Preview({ text }) {
  return <span dangerouslySetInnerHTML={{ __html: marked(text) }} />;
}
