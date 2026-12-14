// bun scripts/check-reviewer-contacts.mjs /path/to/KyPost-Server
// Exercise webmail's real importer and encryption with an in-memory transport.
import { mock } from "bun:test";
import assert from "node:assert/strict";
import { resolve } from "node:path";

const source = resolve(process.argv[2], "frontend/src");
const scope = { orgId: "review", userId: "member" };
let snapshot = { revision: 0, book: null, org: scope.orgId, subject: scope.userId };
mock.module(source + "/api/client.ts", () => ({
  getJSON: async () => structuredClone(snapshot),
  putJSON: async (path, body) => {
    assert.equal(path, "/api/contact-book");
    assert.equal(body.revision, snapshot.revision);
    snapshot = { ...structuredClone(body), revision: body.revision + 1 };
  },
  postJSON: async () => assert.fail("Unexpected photo upload"),
}));
mock.module(source + "/api/contacts.ts", () => ({ IM_SERVICES: [] }));
mock.module(source + "/lib/keyVault.ts", () => ({ isUnlocked: () => true, requireUnlockedKeyMaterial: () => assert.fail() }));
mock.module(source + "/lib/pgpEngine.ts", () => ({ pgpEngine: () => assert.fail() }));
mock.module(source + "/lib/pgpKeyring.ts", () => ({ parseKeyring: () => assert.fail() }));
const { setContactSession, withBook } = await import(source + "/lib/contactBook.ts");
const { importBook } = await import(source + "/lib/contactFiles.ts");
const kek = await crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), "HKDF", false, ["deriveKey"]);
setContactSession({ scope, load: async () => ({ kek, key_version: 1 }) });
const cards = Bun.file(new URL("../docs/play-store/reviewer-contacts.vcf", import.meta.url));
const result = await importBook(new File([await cards.arrayBuffer()], "reviewer.vcf"));
assert.equal(result.imported, 3);
assert.equal(result.skipped, 0);
assert.equal(snapshot.book.index.length, 3);
assert.doesNotMatch(JSON.stringify(snapshot), /example\.invalid|Zoë|Ren Sample|Jun Test|Review/);
await withBook((rows, groups) => {
  assert.deepEqual(rows.map(r => r.fn), ["Zoë Example", "Ren Sample", "Jun Test"]);
  assert.deepEqual(groups.map(g => g.name), ["Review"]);
  assert.equal(rows.filter(r => r.groupIDs.includes(groups[0].id)).length, 2);
}, false);
console.log("Webmail encrypted and reopened three reviewer contacts and one group.");
