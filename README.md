# Blackout

**Cover the sensitive. Keep the useful.**

Blackout is a browser-only tool that finds and redacts personal data in text and CSV files. Paste text or open a `.txt` / `.csv` file, choose how to cover what it finds, check the result side by side, and download the clean file. Nothing is uploaded: all processing happens on your device.

**Live app:** [your Firebase Hosting URL]

## What it detects

| Type | How it is validated |
|---|---|
| Email | Structure and domain check |
| Phone | Indian mobile numbers (with or without +91) and international formats |
| IP address | IPv4 with range checks (`999.300.1.1` is rejected) and IPv6, including compressed forms |
| PAN (India) | Fixed 10-character structure and valid holder-type letter |
| Aadhaar (India) | 12 digits, first digit 2 to 9, Verhoeff checksum |
| Credit card | 13 to 19 digits, Luhn checksum, standard groupings |

Validation matters because patterns alone flag random numbers. A 16-digit number that fails Luhn, or a 12-digit number that fails Verhoeff, is left alone. When two detections overlap, one label wins by priority, then length.

## Redaction modes

- **Full mask:** every match becomes `[REDACTED]`.
- **Partial mask:** keeps enough to verify, such as the last four digits.
- **Pseudonymization:** the same value always gets the same label (for example `EMAIL_01`) throughout the document. Matching is normalized, so `Priya.Nair@Example.com` and `priya.nair@example.com` share one label.

## Features

- Live side-by-side view of the original and sanitized text, with counts per type
- Click any highlight to keep it visible if it is a false alarm
- One-click sample text that includes values that look like personal data but are not
- CSV handled cell by cell, so quoting, commas and multi-line cells survive. Exported cells that start with `=`, `+`, `-` or `@` are neutralized to prevent spreadsheet formula injection
- Detection runs in a Web Worker, so large inputs do not freeze the page
- Download the sanitized file, or the mapping key in pseudonym mode
- Works offline

## Privacy and security

- **No network access.** The page ships a strict Content Security Policy with `connect-src 'none'`, and the app makes no network requests. No analytics, no fonts or scripts from other sites.
- **No user text as HTML.** Text is always inserted with `textContent`, never `innerHTML`.
- **No runtime dependencies.** Development tools only.
- **Linear-time scanners** instead of backtracking regular expressions, tested against a 5 MB pathological input.
- **Size limit.** Files over 2 MB are rejected with a clear message.
- Hosting is a static Firebase Hosting site that serves the built files and security headers. No user text is ever sent to Firebase or any Google service.

## Known limits

Blackout reduces risk. It does not anonymize a document.

- It detects data that follows a fixed format. **It does not detect names, home addresses, dates of birth or free-text clues.** For example, `Priya Nair` in the sample stays visible.
- Unusual formats, such as digits split across lines or numbers written out in words, can be missed. Review the side-by-side view before sharing anything.
- The pseudonym mapping key can re-identify people. Store it separately from the sanitized file.
- This tool uses no AI or machine-learning model.

## Run it locally

```bash
npm ci
npm run dev        # development server
npm test           # unit, property-based, performance and accessibility tests
npm run lint
npm run build      # production build in dist/
npm run preview    # serve the production build
```

## Deploy

```bash
npm run build
npx firebase deploy --only hosting
```

## Architecture

```
index.html                  page and Content Security Policy
src/
  core/                     pure logic, no DOM access
    validators.ts           Luhn, Verhoeff, PAN, IPv4/IPv6, email, phone
    detect.ts               linear scanners and overlap resolution
    redact.ts               full mask, partial mask, pseudonym registry
    csv.ts                  CSV parse, per-cell sanitize, serialize, formula guard
    pipeline.ts             processDocument: text or CSV in, result out
    sample.ts               sample text with traps
  worker/
    sanitize.worker.ts      runs the pipeline off the main thread
    client.ts               request handling and cancellation
  ui/
    app.ts                  rendering, events, accessibility
    styles.css
tests/                      Vitest suites (see below)
docs/PROMPT_LOG.md          prompt log
firebase.json               static hosting and security headers
```

The core is separate from the UI so it can be tested without a browser.

## Requirements and where they are met

| Requirement | Implemented in | Tested in |
|---|---|---|
| Detect emails, phones, IPs, PAN, Aadhaar, cards | `src/core/detect.ts` | `tests/detect-redact.test.ts` |
| Luhn validation for cards | `src/core/validators.ts` | `tests/validators.test.ts`, `tests/properties.test.ts` |
| Aadhaar (Verhoeff) and PAN validation | `src/core/validators.ts` | `tests/validators.test.ts`, `tests/properties.test.ts` |
| Full mask, partial mask, pseudonymization | `src/core/redact.ts` | `tests/detect-redact.test.ts` |
| Consistent pseudonyms across the document | `src/core/redact.ts` (`PseudonymRegistry`) | `tests/detect-redact.test.ts` |
| `.txt` and `.csv` input | `src/core/csv.ts`, `src/ui/app.ts` | `tests/csv.test.ts` |
| Side-by-side view with counts | `src/ui/app.ts` | `tests/ui-a11y.test.ts` |
| One-click download | `src/ui/app.ts` | `tests/ui-a11y.test.ts` |
| One-click sample loader | `src/core/sample.ts`, `src/ui/app.ts` | `tests/detect-redact.test.ts` |
| Client-side only | `index.html`, `firebase.json` (CSP) | `tests/ui-a11y.test.ts` |
| Efficiency on large input | `src/core/detect.ts`, `src/worker/` | `tests/perf.test.ts` |
| Accessibility | `index.html`, `src/ui/` | `tests/ui-a11y.test.ts` (axe-core) |

## Testing

[64] tests across unit, property-based (fast-check), performance and accessibility suites. They cover valid and invalid checksum vectors, values that must not be flagged, overlap resolution, pseudonym consistency, CSV edge cases, and a 5 MB pathological input.

Audits on the production build: Lighthouse [Performance / Accessibility / Best Practices / SEO scores], and axe-core with no violations in light and dark mode.

## Prompt log

See [docs/PROMPT_LOG.md](docs/PROMPT_LOG.md).

## License

[Add a LICENSE file, for example MIT, and name it here]
