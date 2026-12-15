import { searchNonce } from "./powSearch";

self.onmessage = (e: MessageEvent<{ token: string; bits: number }>) => {
  self.postMessage(searchNonce(e.data.token, e.data.bits, 0, Number.MAX_SAFE_INTEGER));
};
