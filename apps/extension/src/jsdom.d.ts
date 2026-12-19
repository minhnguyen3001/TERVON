// jsdom ships no types and @types/jsdom is not installed; tests use only this much of it.
declare module "jsdom" {
  export class JSDOM {
    constructor(html?: string, options?: { url?: string });
    window: { document: Document };
  }
}
