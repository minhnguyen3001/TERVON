// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import { execSync } from 'node:child_process';

export function checkout(branch: string): Buffer {
  return execSync(`git checkout ${branch}`);
}
