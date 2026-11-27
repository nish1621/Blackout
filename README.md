# Blackout

Browser-only PII detection and redaction for pasted text and `.txt` / `.csv` files. Blackout detects emails, phone numbers, IPv4/IPv6 addresses, Indian PAN and Aadhaar numbers, and payment cards completely on-device with zero runtime dependencies and zero network requests.

## Privacy & Security Guarantees

- **100% browser-local execution**: Zero runtime dependencies, zero external APIs, zero analytics, zero CDN fonts/scripts/images.
- **Strict Content Security Policy**: Enforced in both [`index.html`](index.html) `<meta>` and [`firebase.json`](firebase.json) HTTP headers:
  `default-src 'none'; script-src 'self'; style-src 'self'; worker-src 'self'; connect-src 'none'; img-src 'none'; font-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-src 'none'` (plus `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer` in `firebase.json`).
- **XSS-safe DOM rendering**: Never uses `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `eval`; all user text is rendered via `document.createTextNode`, `textContent`, and `DocumentFragment`.
- **CSV formula-injection defense**: `neutralizeFormula` prefixes leading `=`, `+`, `-`, `@`, `\t`, or `\r` with `'` before RFC 4180 quoting in both `sanitized.csv` and `mapping-key.csv`.
- **Bounded memory & fail-closed UX**: Enforces a 2 MB UTF-8 cap on both file uploads and pasted text with a visible `role="alert"` error banner, plus a `Clear` button that wipes input, output, and pseudonym mappings from memory.

## Architecture Overview

```text
index.html + src/main.ts
  └── src/ui/app.ts + src/ui/styles.css      # Blackout Strip UI, chunked large-file rendering,
        │                                    # delegated roving-tabindex review & export controls
        ▼
  src/worker/client.ts                       # Monotonic requestId race guard + flushLatest()
        │
        ▼ (module Web Worker, worker-src 'self')
  src/worker/sanitize.worker.ts
        │
        ▼
  src/core/pipeline.ts                       # Zero-DOM pure engine
    ├── src/core/validators.ts               # Luhn, Verhoeff D5, PAN, IPv4/IPv6, Email, Phone
    ├── src/core/detect.ts                   # Linear-time scanners + priority/length overlap resolver
    ├── src/core/redact.ts                   # Full, Partial, and O(1) normalized Pseudonymizer
    ├── src/core/csv.ts                      # RFC 4180 per-cell parser/serializer + formula neutralization
    ├── src/core/sample.ts                   # Built-in sample with valid & invalid checksum vectors
    └── src/core/types.ts                    # Shared strict TypeScript domain & worker types
```

## Requirement Traceability Matrix

| Requirement                                                                                                | Implementation                                                                                                   | Verification                                                                                                         |
| ---------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Zero runtime dependencies & strict TS (`strict`, `noUncheckedIndexedAccess`)                               | [`package.json`](package.json), [`tsconfig.json`](tsconfig.json)                                                 | [`npm run build`](package.json)                                                                                      |
| Luhn card validation (13–19 digits, no all-same)                                                           | [`src/core/validators.ts`](src/core/validators.ts) (`luhn`)                                                      | [`tests/validators.test.ts`](tests/validators.test.ts), [`tests/properties.test.ts`](tests/properties.test.ts)       |
| Verhoeff $D_5$ Aadhaar validation (12 digits, starts `2–9`, no `VI` in prod)                               | [`src/core/validators.ts`](src/core/validators.ts) (`verhoeff`)                                                  | [`tests/validators.test.ts`](tests/validators.test.ts), [`tests/properties.test.ts`](tests/properties.test.ts)       |
| Uppercase PAN validation (10 entity codes, no lowercase words)                                             | [`src/core/validators.ts`](src/core/validators.ts) (`validPan`)                                                  | [`tests/validators.test.ts`](tests/validators.test.ts)                                                               |
| IPv4 (no leading zeros) & IPv6 (full, compressed, IPv4-mapped)                                             | [`src/core/validators.ts`](src/core/validators.ts) (`validIpv4`, `validIpv6`)                                    | [`tests/validators.test.ts`](tests/validators.test.ts)                                                               |
| Structural email & Indian / E.164 phone validation                                                         | [`src/core/validators.ts`](src/core/validators.ts) (`validEmail`, `validPhone`)                                  | [`tests/validators.test.ts`](tests/validators.test.ts)                                                               |
| Linear-time ReDoS-safe scanners & `+91` Aadhaar guard                                                      | [`src/core/detect.ts`](src/core/detect.ts) (`detect`, `resolveOverlaps`)                                         | [`tests/detect-redact.test.ts`](tests/detect-redact.test.ts), [`tests/perf.test.ts`](tests/perf.test.ts)             |
| Full, Partial (`a@example.com`, `::1`), & $O(1)$ Pseudonym modes                                           | [`src/core/redact.ts`](src/core/redact.ts) (`partialMask`, `PseudonymRegistry`)                                  | [`tests/detect-redact.test.ts`](tests/detect-redact.test.ts), [`tests/properties.test.ts`](tests/properties.test.ts) |
| RFC 4180 per-cell CSV isolation, shared pseudonyms, formula defense                                        | [`src/core/csv.ts`](src/core/csv.ts) (`parseCsv`, `sanitizeCsv`, `neutralizeFormula`)                            | [`tests/csv.test.ts`](tests/csv.test.ts), [`tests/properties.test.ts`](tests/properties.test.ts)                     |
| Built-in sample with valid & invalid checksum traps                                                        | [`src/core/sample.ts`](src/core/sample.ts) (`SAMPLE_TEXT`)                                                       | [`tests/detect-redact.test.ts`](tests/detect-redact.test.ts)                                                         |
| Off-main-thread Web Worker & stale request cancellation                                                    | [`src/worker/sanitize.worker.ts`](src/worker/sanitize.worker.ts), [`src/worker/client.ts`](src/worker/client.ts) | [`tests/ui-a11y.test.ts`](tests/ui-a11y.test.ts)                                                                     |
| Blackout Strip UI, 2 MB cap, chunked view, Clear, XSS-safe DOM, A11y                                       | [`index.html`](index.html), [`src/ui/app.ts`](src/ui/app.ts), [`src/ui/styles.css`](src/ui/styles.css)           | [`tests/ui-a11y.test.ts`](tests/ui-a11y.test.ts)                                                                     |
| Strict CSP (`connect-src 'none'`, `worker-src 'self'`, `frame-ancestors 'none'`) & Firebase static hosting | [`index.html`](index.html), [`firebase.json`](firebase.json), [`.firebaserc`](.firebaserc)                       | [`tests/ui-a11y.test.ts`](tests/ui-a11y.test.ts)                                                                     |

## Setup & Commands

```bash
# Install dev dependencies (zero runtime dependencies)
npm install

# Run development server
npm run dev

# Run unit, property, performance, and jsdom/axe tests
npm test

# Run tests with V8 coverage report
npm run test:coverage

# Lint and check formatting
npm run lint
npm run format:check

# Type-check and build production bundle into dist/
npm run build

# Preview production build locally
npm run preview
```

## Firebase Hosting Deployment

1. Build the static bundle: `npm run build`
2. Authenticate and select your Firebase project:
   ```bash
   npx firebase login
   npx firebase use <your-firebase-project-id>
   ```
3. Deploy static assets and strict security headers from `firebase.json`:
   ```bash
   npx firebase deploy --only hosting
   ```
