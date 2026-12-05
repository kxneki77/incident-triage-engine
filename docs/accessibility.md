# Accessibility: how the web page was checked

The page is `web/index.html`, `web/app.js` and `web/styles.css`, served at `/` by `api.create_app`. The target is WCAG 2.2 level AA. The checks below were run on the page as built at commit `ccd5e8a`. Since then, `web/app.js` has gained one text-only change: the root-cause panel explains an escalation for unread log lines. No markup, style or focus behaviour changed.

## Automated: axe-core

- **Tool:** axe-core 4.12, injected into the page and run in a headless browser driven by Playwright.
- **Rules:** WCAG 2.0, 2.1 and 2.2 at levels A and AA, plus axe's best-practice rules.
- **States:** the empty page and a full report, each in the light and the dark colour scheme (`prefers-color-scheme`).
- **Result:** 0 violations in all four runs.

An automated scan cannot judge every WCAG criterion, so the manual checks below were run as well.

## Keyboard only

The whole flow was run with the keyboard alone (Tab, Shift+Tab, Enter, Space, arrow keys in the environment radio group):

1. The skip link ("Skip to results") is the first stop.
2. Load a sample, or choose a file or paste text, then set the environment, service and change note. Every field has a visible label.
3. Press Triage. While Gemini works, the result region is `aria-busy` and shows a seconds counter.
4. When the report arrives, focus moves to its heading and a polite live region announces it.
5. Each command's Copy button and the raw-JSON Copy button are reachable and work with Enter and Space.
6. A bad request (for example empty input or an oversized file) shows an error summary that takes focus.

Focus is always visible: a two-tone ring, a 3 px yellow outline (`#ffbf00`) inside a 6 px near-black shadow, so it stands out on light and dark surfaces.

## Colour and contrast

Colour never carries meaning alone: each severity has its text label and a distinct icon shape. The contrast ratios below are computed with the WCAG formula from the colour tokens in `web/styles.css`. The AA minimum is 4.5:1 for body text.

| Pair | Light | Dark |
|---|---|---|
| Body text on a panel | 17.8:1 | 14.3:1 |
| Muted text on a panel | 7.9:1 | 8.4:1 |
| Muted text on the page background | 6.8:1 | 9.1:1 |
| Command text in the code well | 13.7:1 | 16.3:1 |
| Button text on the action colour | 7.8:1 | 8.3:1 |
| Severity text on its badge (SEV1 to SEV4) | 6.4 to 8.5:1 | 8.0 to 10.1:1 |
| OK text on a panel | 6.5:1 | 9.7:1 |

The lowest pair is 6.4:1 (light SEV1 badge), above the 4.5:1 minimum.

## Zoom, reflow and motion

- No horizontal page scroll at 375 px wide (a phone) or at 200% browser zoom. Long commands and log lines wrap (`overflow-wrap: anywhere`) or scroll inside their own box.
- Animations run only under `prefers-reduced-motion: no-preference`.

## Guarded by tests

`tests/test_web.py` fails if the page loses any of these:

- `tests/test_web.py::test_every_field_has_a_label`
- `tests/test_web.py::test_accessibility_hooks_are_in_place` (skip link, polite live region, `aria-busy`, focus on the results heading, reduced motion, dark scheme, one icon per severity)
- `tests/test_web.py::test_report_strings_are_never_parsed_as_html`
- `tests/test_web.py::test_page_needs_no_inline_script_or_style`

## Not done

- **No screen-reader run.** The page was not tested with VoiceOver, NVDA or JAWS. Its landmarks, labels and live region follow the patterns those readers support, but that is not proof.
- No testing with disabled users.
- Windows High Contrast / forced-colors mode was not checked.
- axe is not run in CI. The checks above are a record of one run, not a gate.
