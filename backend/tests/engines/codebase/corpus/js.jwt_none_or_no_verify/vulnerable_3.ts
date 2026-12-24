// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import jwt from 'jsonwebtoken';

export function issue(payload: object): string {
  return jwt.sign(payload, '', { algorithm: 'none' });
}
