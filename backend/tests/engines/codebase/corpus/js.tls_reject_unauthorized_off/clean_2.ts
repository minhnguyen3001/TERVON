// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import https from 'https';
import { readFileSync } from 'fs';

export const agent = new https.Agent({ ca: readFileSync('/etc/ssl/internal-ca.pem') });
