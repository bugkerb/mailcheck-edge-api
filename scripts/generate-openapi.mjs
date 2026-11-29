import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildOpenApiSpec } from "../src/docs/openapi.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

const specJson = JSON.stringify(buildOpenApiSpec("https://mailcheck-edge-api.jiratthapol.workers.dev"), null, 2) + "\n";

for (const relPath of ["public/openapi.json", "rapidapi/openapi-rapidapi.json"]) {
  const fullPath = resolve(rootDir, relPath);
  mkdirSync(dirname(fullPath), { recursive: true });
  writeFileSync(fullPath, specJson, "utf8");
  console.log(`Wrote ${relPath}`);
}
