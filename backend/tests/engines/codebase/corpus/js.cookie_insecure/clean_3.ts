// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import session from 'express-session';

export function sessions(secret: string) {
  return session({ secret, resave: false, saveUninitialized: false });
}
