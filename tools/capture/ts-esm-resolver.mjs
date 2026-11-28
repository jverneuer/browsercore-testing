/**
 * ESM resolve hook for running the TypeScript capture tools directly with
 * Node's built-in type stripping: a `./x.js` specifier (required by the
 * NodeNext module resolution used in tsconfigs) is rewritten to `./x.ts`
 * when only the `.ts` source exists.
 *
 * Registered by capture-cli.mjs before importing the tools. No dependency,
 * nothing shipped — tools/ is a local ritual, not part of the npm package.
 */
import { accessSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

export function resolve(specifier, context, nextResolve) {
    const isRelative = specifier.startsWith("./") || specifier.startsWith("../");
    if (isRelative && specifier.endsWith(".js") && context.parentURL !== undefined) {
        const asTs = pathToFileURL(
            fileURLToPath(new URL(specifier, context.parentURL)).replace(/\.js$/, ".ts"),
        ).href;
        try {
            accessSync(fileURLToPath(asTs));
            return nextResolve(asTs, context);
        } catch {
            // Fall through: let Node resolve it (maybe a real .js sibling).
        }
    }
    return nextResolve(specifier, context);
}
