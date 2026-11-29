/**
 * Recording format for real-Chrome traffic captures.
 *
 * Single source of truth: `src/capture/recording-format.ts`. The capture
 * harness writes that format; the normaliser in `src/` reads and validates
 * the same typed shape. This barrel keeps the tools' `./types.js` import
 * paths stable.
 */
export * from "../../src/capture/recording-format.js";
