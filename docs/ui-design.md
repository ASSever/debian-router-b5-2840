# Interface design and language

The Language control in the header is available before sign-in. English is the default. Changing the language updates the document language, page labels, form feedback and measurement formats in place. The browser stores only `en` or `ru` in `debian-router.locale`. The control still works for the open page if storage is disabled.

The Russian messages live in `frontend/src/messages.ts`. Present values with the selected locale at the UI boundary. Keep protocol names, fields sent to the API, addresses, identifiers and user input in their original form. The browser and operating system supply native control messages, including the file chooser and built-in HTML validation.

The dark theme uses shared tokens for surfaces, controls, cards, focus, tables, errors, dialogs and pending changes. Error messages have an alert role. Routine feedback uses a status role, and countdown values use a timer role to avoid announcing every tick. The restore dialog uses the native browser modal and returns focus to its opener on close.

Check both languages at 320, 360, 390, 768, 1024 and 1440 CSS pixels. Verify that the document width stays within the viewport, keyboard focus stays visible and error text appears as an alert in the accessibility tree. Open and dismiss the restore dialog without submitting a file. On a physical phone, also check navigation, switching and retaining the language after a reload.

## Touch and the visible viewport

Aim for at least 44 by 44 CSS pixels per primary target. This is a product goal, not a claim about WCAG AA. Measure the button or link, or the associated label for a single checkbox or radio. Keep a visible focus ring, an accessible name and a non-hover way to reach every action. Use the row disclosure for dense lists. Respect safe area insets and leave pinch zoom enabled.

Run [the packaged browser test](../tests/browser-e2e.py) with matching API and web files. It checks all routes with the menu open and measures [rendered rectangles](../frontend/e2e/touchAudit.ts), including a separate pass with details expanded. It checks document width, intersections and visible centre points. Repeat with representative data since the number of controls varies. For the synthetic cases build the UI in `frontend` and run `npx playwright test -c playwright.review.config.ts -g "touch controls"` with the three Playwright browsers installed. The fixtures intercept writes locally. Check edit, delete, Escape, enlarged text, an alert and the pending-change shortcut.

On a long System page, open Restore archive and rotate with the password field focused. With the keyboard open, scroll inside the dialog to Preview changes and Cancel. Cancel without selecting a file and verify focus returns. In a pending transaction use Cancel and review network change to move to its banner without submitting either form. This shortcut does not extend the deadline. The automated test models a shorter VisualViewport with a top offset and simulated insets. It cannot verify the behaviour of an actual keyboard, the cutout or system autofill.

The browser regression uses Playwright 1.65.2. The manual audit uses the WCAG 2.2 criteria for reflow, text and control contrast, visible focus, and status messages. [Playwright](https://playwright.dev/docs/intro) · [WCAG 2.2](https://www.w3.org/TR/2023/REC-WCAG22-20231005/)
