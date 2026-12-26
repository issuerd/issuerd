import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const root = process.argv[2];
if (!root) throw new Error("evidence directory is required");
const forbiddenKeys = new Set([
  "access_token", "refresh_token", "id_token", "assertion", "client_secret",
  "clientSecret", "private_key", "privateKey", "privateKeyPem", "authorization",
  "cookie", "set-cookie", "dpop", "proof", "jti", "external_subject", "replay_key",
]);
let files = 0;

function inspect(value, path) {
  if (typeof value === "string") {
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(value)) {
      throw new Error(`${path} contains private-key material`);
    }
    if (/^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) {
      throw new Error(`${path} contains a compact JWS`);
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((entry, index) => inspect(entry, `${path}[${index}]`));
    return;
  }
  if (typeof value === "object" && value !== null) {
    for (const [key, entry] of Object.entries(value)) {
      if (forbiddenKeys.has(key)) throw new Error(`${path}.${key} is forbidden evidence`);
      inspect(entry, `${path}.${key}`);
    }
  }
}

function walk(directory) {
  for (const name of readdirSync(directory)) {
    const path = join(directory, name);
    if (statSync(path).isDirectory()) {
      walk(path);
    } else if (name.endsWith(".json")) {
      if (statSync(path).size > 1024 * 1024) throw new Error(`${path} exceeds the evidence size cap`);
      inspect(JSON.parse(readFileSync(path, "utf8")), path);
      files += 1;
    }
  }
}
walk(root);
if (files === 0) throw new Error("no JSON evidence was collected");
console.log(JSON.stringify({ ok: true, sanitizedJsonFiles: files }));
