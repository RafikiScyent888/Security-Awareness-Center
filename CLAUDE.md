# Security Awareness Center — project context

Read with `/root/.claude/CLAUDE.md`, which sets the rules and wins over this file: push to GitHub after each verified change,
AAA contrast on painted pixels, the royal palette, the program footer, Easier reading everywhere.

## What this is

Fifteen generated breaches for Security+ (SY0-701), each seen through seven domain lenses, then a tile where the student builds the fix, and a capstone. One page, `index.html`; the engine in `assets/`. GitHub Pages serves `main`.

## The accreditation pass (14 December 2026)

The owner asked what was next for accreditation and said yes to the program footer on every site. Every page was measured as it
opens (desk and phone), after every press, with every control reached by Tab and hovered, on a device set to dark, with each theme saved, and
for footers, covers, overlap, width and outside fetches. Before: 0 of 500 runs under the floor as the page opened (0 of 488 on a dark device, 0 of 506 and 500 with each theme saved), none after presses or with focus and hover; covers, width and outside fetches clear. On a phone eight lines of the tiles' questions, and a Check button, were cut off at the tile's edge, and the program footer was missing. After: 0 under the floor in every state, nothing cut off.
- **The program footer** on every page. The page's own footer (how its exercises are generated, that its data is synthetic) stays,
  as an `<aside class="pg">` just above it; `footer.pg` in `assets/style.css` became `aside.pg`.
- **Phones.** The objective picker (`.pg-bar select`) sized itself to its longest option, up to 633px, so the page scrolled sideways
  on a phone; it keeps to the bar now. A card's questions (`.qs`) sat in one grid column as wide as the widest select in the
  card, 509px on a 390px phone, and the rounded card (`section.step` or `section.tile`, `overflow: hidden`) cut their words and
  Check buttons off; the column is `minmax(0,1fr)` now, so every question wraps inside the card (`verify/overlap.mjs`). The
  kill-chain tile's rows (`.chain`, `.chain__row`) had the same grid (537px rows in a 321px card) and stack under 520px now;
  their evidence and the questions that quote it (`.q__ask`) wrap long paths and addresses ("\\Microsoft\\Windows\\...",
  "91.199.172.142:443") instead of running off the card.

## Checks: `verify/` (need Playwright and Chromium; not needed to run the site)

`bash verify/all.sh` runs the program's tools on every page (see CySA-Sims' and Network-Sims' CLAUDE.md for how each works and was
calibrated).
