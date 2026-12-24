// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import { Server } from 'socket.io';

export function attach(server: unknown) {
  return new Server(server as never, { cors: { origin: 'https://app.example', credentials: true } });
}
