# EdgeGate Accessibility Review — WCAG 2.2 AA targets

## Contrast (measured on shipped palette)
| Pair | Ratio | Use |
|---|---|---|
| Night ink #EDEFF2 on Night #0B0E12 | 15.2:1 | Console body text |
| Pass #35C07F on Night #0B0E12 | 8.1:1 | Dark-mode success |
| Deny #F26B5C on Night #0B0E12 | 6.3:1 | Dark-mode deny |
| Signal #F5B800 on Ink #101418 | 10+:1 | Lane accent on dark |
| Ink #101418 on Paper #FFFFFF | 17.9:1 | Light-mode body |
| Signal Deep #8A6400 on Paper | 4.9:1 | Light-mode accents (AA for normal text) |

## State encoding
All ten semantic states use silhouette + label + color. "Unknown" renders as the hollow outline of the shape it replaces — never a fifth color.

## Interaction
- Tap targets ≥ 44pt on mobile concepts.
- Focus: 2px ink ring (light) / 2px signal ring (dark).
- Status chips always pair glyph ■/○/◐ with text label.
- Terminal output remains machine-readable plain text (`--json`, exit codes).
