// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import { createDecipheriv } from 'crypto';

export function decrypt(key: Buffer, data: Buffer) {
  return createDecipheriv('rc4', key, null).update(data);
}
