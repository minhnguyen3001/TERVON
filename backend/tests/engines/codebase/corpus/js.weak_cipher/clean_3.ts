// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import { createDecipheriv } from 'crypto';

export function decrypt(key: Buffer, iv: Buffer, data: Buffer) {
  return createDecipheriv('aes-256-cbc', key, iv).update(data);
}
