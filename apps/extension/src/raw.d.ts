/** Files imported as text (vitest `?raw`; build.mjs loads them the same way). */
declare module "*?raw" {
  const text: string;
  export default text;
}
