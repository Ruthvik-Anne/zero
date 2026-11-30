# Store assets

Everything the Play Console listing needs lives here.

| File | Purpose |
|---|---|
| `../listing.md` | Title, descriptions, category, contact, asset requirements |
| `../privacy-policy.md` | Published privacy policy |
| `../terms.md` | Published terms of service |
| `../data-safety.md` | Data safety form answers and justifications |
| `../release-checklist.md` | Gate before every published build |

Assets are **not** checked in until they are captured from a release build with
demo data: `store/assets/icon-512.png`, `store/assets/feature.png`, and
`store/assets/phone-*.png`. Capturing them from a debug build with a fake peer is
allowed only for a dry run; the published set must come from the release build.

Never put real tokens, session ids, secrets, or personal data in a screenshot.
