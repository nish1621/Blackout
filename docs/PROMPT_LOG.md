# Blackout Prompt & Engineering Log

## Phase 1: Setup (Vite, TypeScript, ESLint, Prettier, Vitest)

- **What we did**: Added `.gitignore`, `.prettierrc`, `.prettierignore`, `eslint.config.js`, `tsconfig.json` (`strict: true`, `noUncheckedIndexedAccess: true`), `vite.config.ts` (`worker.format: "es"`, `vitest` config), `package.json` with zero runtime dependencies, `index.html` with strict CSP `<meta>`, and initial `src/` + `tests/` scaffold.
- **What went wrong**: `eslint .` initially failed with `@typescript-eslint/no-unsafe-assignment` on `eslint.config.js` because the JS config file was outside `tsconfig.json` project service coverage, and Prettier formatted `README.md` prematurely.
- **How we fixed it**: Added `...tseslint.configs.disableTypeChecked` for `**/*.js` in `eslint.config.js`, ignored `package-lock.json` in `.prettierignore`, and restored `README.md` until Phase 7.

## Phase 2: Core PII Engine (`src/core/`)

- **What we did**: Implemented zero-DOM validators (`luhn`, `verhoeff`, `verhoeffChecksum`, `validPan`, `validIpv4`, `validIpv6`, `validEmail`, `validPhone`), linear-time non-backtracking scanners (`detect`, `resolveOverlaps`) with explicit `+91` Aadhaar misclassification guard, redactors (`partialMask`, `PseudonymRegistry` $O(1)$ allocator, `redactText`), RFC 4180 per-cell CSV engine (`parseCsv`, `serializeCsv`, `sanitizeCsv`, `neutralizeFormula`), `processDocument`, and `SAMPLE_TEXT`.
- **What went wrong**: While auditing phone boundary scanning, `isPhoneCandidateChar` included `)` so parenthesized prose like `(call +91 98765 43210)` could swallow the trailing `)` and fail parenthesis balance in `validPhone`.
- **How we fixed it**: Tracked `parenDepth` in `scanPhones` so unmatched closing parentheses terminate the candidate cleanly before validation.

## Phase 3: Tests (Unit, Trap, Property, and Performance)

- **What we did**: Added `tests/utils/generators.ts` (keeping Verhoeff `VI` out of the production bundle), `tests/validators.test.ts`, `tests/detect-redact.test.ts`, `tests/csv.test.ts`, `tests/properties.test.ts` (`fast-check` invariants), and `tests/perf.test.ts` (ReDoS candidates `< 100 ms`, 5 MB pathological input, and 1.5 MB 10,000-row CSV `< 500 ms`).
- **What went wrong**: One assertion typo in `tests/csv.test.ts` expected `'+XX XXXXX 3210` instead of `'+XX XXXXX X3210` for partial phone masking, and under parallel Vitest execution the 1.5 MB CSV test occasionally exceeded `500 ms` due to per-cell `counts` and `rawQuotesBefore` array allocations.
- **How we fixed it**: Fixed the test expectation, eliminated `rawQuotesBefore` empty array allocations (`null` unless escaped quotes exist), and inlined the cell redaction accumulation loop in `sanitizeCsv`.

## Phase 4: Web Worker and UI Wiring

- **What we did**: Created `src/worker/sanitize.worker.ts` and `src/worker/client.ts` with monotonic `requestId` tracking and `flushLatest()`, updated `index.html` and `src/ui/styles.css` preserving the Blackout Strip design while fixing all 7 UX/a11y items (default editable `#input`, 2 MB upload+paste cap with `role="alert"` `#error`, light/dark `:focus-visible` contrast, `role="region"` + `aria-labelledby`, delegated roving-tabindex `<mark>` navigation, wrapping mobile `.hero-note`, `Clear` button, capped stagger delay), and added chunked rendering (`RENDER_CHUNK_CHARS = 32_000`) for large files.
- **What went wrong**: Copy/Download immediately after typing inside the 120 ms debounce window could have read a prior worker result instead of the newly edited text if `debounceTimer` was simply cleared.
- **How we fixed it**: Added `lastSanitizedKey` tracking and `ensureLatestResult()` so Copy and Download force/await sanitization of the current state before exporting.

## Phase 5: Accessibility and Security Pass

- **What we did**: Created `tests/ui-a11y.test.ts` (XSS text-node verification, CSP checks, error banner, roving tabindex, chunked rendering, stale-worker guard, and `axe-core`), ran Lighthouse (`performance: 99`, `accessibility: 100`, `best-practices: 100`, `seo: 91`) and headless Chrome CDP + `axe-core` across light mode, dark mode, `prefers-reduced-motion: reduce`, and `375x812` mobile viewport.
- **What went wrong**:
  1. `axe-core` flagged `landmark-unique` because both `.panel` `<section>` wrappers and inner `#review` / `#output` regions used `aria-labelledby` with the same heading IDs.
  2. Real Chrome `axe-core` flagged `label-content-name-mismatch` (WCAG 2.5.3) on `<mark>` elements because `aria-label` did not begin with the visible match text + badge label.
- **How we fixed it**: Changed `.panel` wrappers in `index.html` to `<div>` while keeping `role="region"` and `aria-labelledby` on `#review` and `#output`, and prefixed `<mark>` `aria-label` with `${m.text} ${badgeText}` with `aria-hidden="true"` on the decorative `<small>` badge—achieving 0 `axe-core` violations in both light and dark modes.

## Phase 6: Deployment Config & Final Perf Tuning

- **What we did**: Added `firebase.json` (static `public: "dist"`, SPA rewrite, `Content-Security-Policy` with `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Permissions-Policy`) and `.firebaserc`, plus a `firebase.json` header verification test in `tests/ui-a11y.test.ts`.
- **What went wrong**: Under multi-worker CPU load during full `vitest run`, the 5 MB pathological input and 1.5 MB CSV perf tests sporadically drifted just above `500 ms` (`514 ms` / `521 ms`).
- **How we fixed it**: Added `countAsciiDigits` lower-bound gating in `detect` (`>= 4` for PAN/IPv4, `>= 7` for Phone, `>= 12` for Aadhaar, `>= 13` for Card), digit-run skipping on invalid left boundaries in `scanCards` and `scanAadhaar`, single-pass CSV line serialization without redundant sorting, and regex-free `neutralizeFormula` / `csvEscape`.

## Phase 7: Documentation & Clean-Clone Verification

- **What we did**: Wrote `README.md` (architecture, privacy guarantees, requirement-to-file-to-test traceability table, local/Firebase commands) and `docs/PROMPT_LOG.md`, ran full coverage/lint/build checks, and performed a fresh clean-clone verification (`git clone`, `npm install`, `npm test`, `npm run build`, and repo size check).
- **What went wrong**: Nothing failed in Phase 7; live `firebase deploy` remains gated on user authentication/project selection (`firebase login` / `firebase use`).
- **How we fixed it**: Documented the exact deploy commands in `README.md` and the final open checklist.
