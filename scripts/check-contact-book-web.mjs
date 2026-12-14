// Run from this checkout with the path to the KyPost-Server checkout as the argument.
// Import the actual web implementation from the commit that produced the JVM fixture.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

const repo = process.argv[2];
if (!repo) throw new Error("Pass the path to the KyPost-Server checkout");
const source = execFileSync("git", ["-C", repo, "show",
  "4712c471047cb9668e93b1d13e9456c97569e12c:frontend/src/ky-ui/keyring.js"]);
const { openEnvelope } = await import("data:text/javascript;base64," + source.toString("base64"));
// ContactBookCrypto.seal using the same synthetic key and JSON as ContactBookCryptoTest.
const packet = Buffer.from(
  "AQAAAANQ+i7fI1js1cpIkVehvumxN0gCvSuA8bA+BMj/ZerO5v16PjiRZJy6baRcrfb+VZMlfn9n5Rp3obp+ajqTXupflJrPGhSlQUMZwg==",
  "base64",
);
const key = await crypto.subtle.importKey("raw", Uint8Array.from({length: 32}, (_, i) => i), "HKDF", false, ["deriveKey"]);
const scope = {app: "kypost", orgId: "org", userId: "user", purpose: "contacts/1/8", keyVersion: 3};
const plain = await openEnvelope(key, scope, packet);
assert.deepEqual(JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(plain)),
  {rows: [{uid: "u", fn: "Zoë"}], groups: []});
await assert.rejects(openEnvelope(key, {...scope, purpose: "contacts/1/7"}, packet));
console.log("Webmail opened the Android book only at the expected revision.");
