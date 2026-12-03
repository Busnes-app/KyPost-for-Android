Vendored byte-for-byte from ky-ui `src/brand.json` (Ky default) and `src/brand-krotri.json` (Krotri, Play flavor); `brand-build.json` and `brand-build-krotri.json` are their generated forms. Refresh from ky-ui:

```sh
node <ky-ui>/scripts/brand.mjs brand/brand.json > brand/brand-build.json
node <ky-ui>/scripts/brand.mjs brand/brand-krotri.json > brand/brand-build-krotri.json
```

`app/build.gradle.kts` reads `brand-build-krotri.json` for `play` and `brand-build.json` for `github` and `fdroid`; never edit these files by hand.
