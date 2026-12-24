// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import * as crypto from 'crypto';

export function tokenDigest(token: string): string {
  return crypto.createHash("md5").update(token).digest("hex");
}
