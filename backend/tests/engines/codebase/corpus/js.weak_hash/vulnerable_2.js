// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import { createHash } from 'crypto';

export function sign(data) {
  return createHash('sha1').update(data).digest('base64');
}
