# Interface design and language

The Language control in the header is available before sign-in. English is the default. Changing the language updates the document language, page labels, form feedback and measurement formats in place. The browser stores only `en` or `ru` in `debian-router.locale`. The control still works for the open page if storage is disabled.

The Russian messages live in `frontend/src/messages.ts`. Present values with the selected locale at the UI boundary. Keep protocol names, fields sent to the API, addresses, identifiers and user input in their original form. The browser and operating system supply native control messages, including the file chooser and built-in HTML validation.

The dark theme uses shared tokens for surfaces, controls, cards, focus, tables, errors, dialogs and pending changes. Error messages have an alert role. Routine feedback uses a status role, and countdown values use a timer role to avoid announcing every tick. The restore dialog uses the native browser modal and returns focus to its opener on close.

Check both languages at 320, 390, 768 and 1440 CSS pixels. Verify that the document width stays within the viewport, keyboard focus stays visible and error text appears as an alert in the accessibility tree. Open and dismiss the restore dialog without submitting a file. On a physical phone, also check navigation, switching and retaining the language after a reload.

The browser regression uses Playwright 1.65.2. The manual audit uses the WCAG 2.2 criteria for reflow, text and control contrast, visible focus, and status messages. [Playwright](https://playwright.dev/docs/intro) · [WCAG 2.2](https://www.w3.org/TR/2023/REC-WCAG22-20231005/)
