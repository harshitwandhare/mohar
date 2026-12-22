# Design system

Every page of the Mohar site and the team dashboard is built from one set of tokens and a small number of components. This page explains each one and why it has the value it has. The values live in [`site/tokens.css`](https://github.com/harshitwandhare/mohar/blob/main/site/tokens.css), and the [specimen page](https://mohar-liard.vercel.app/specimen.html) shows all of them live.

If you are adding to the site, read the rules near the end first. A test enforces the most important one: colours are only ever written in `tokens.css`.

## Principles

The look follows Apple's Human Interface Guidelines for layered interfaces, adapted to a warm dark ground and one red accent.

1. **Content first, controls float above it.** The page has two layers. Content sits on solid surfaces. Navigation (the header, menus, the dashboard's role switcher and the footer card) floats above it on glass. Glass is never used for content, because text over a moving blur is harder to read.
2. **One accent.** The seal red marks the primary action in a view and the single most important tile in a section. Everything else is ground, surfaces and text.
3. **Shapes nest.** Corner radii are concentric, so a tile inside a panel has a smaller radius than the panel by about the padding between them. Buttons, tabs and chips are capsules.
4. **Readable by everyone.** Body text passes 4.5:1 on every surface, tap targets are 44 pixels each way, and every effect has an off switch that the browser can flip for the reader.
5. **Show the product.** Terminal output, receipts and real figures stand in for illustrations. The home page uses no stock photographs.

## Layers

From the back of the page to the front:

| Layer | What it is | Tokens |
| --- | --- | --- |
| Ambient light | A 10 KB blurred picture of the seal's gold and vermilion, fixed behind the page | `site/assets/ambient.webp`, made by `tools/logo/ambient.py` |
| Ground | The page colour, visible between sections | `--ground` |
| Content | Tiles, panels, code wells and tables, all solid | `--surface-1`, `--surface-2`, `--surface-inset`, `--ground-deep` |
| Navigation | The header, menus, tab bars and the footer card, all glass | `--glass-thin`, `--glass`, `--glass-thick` |

The ambient light is a picture and not a CSS gradient on purpose. It costs one small request, looks the same in every browser, and gives the glass something warm to pick up as the page scrolls under it.

## Colour

### Ground and surfaces

| Token | Value | Use |
| --- | --- | --- |
| `--ground` | `#16130f` | Page background |
| `--ground-deep` | `#0c0a08` | Code blocks, terminal panels, the receipt JSON |
| `--surface-1` | `#1f1a15` | Content tiles |
| `--surface-2` | `#2a231b` | Raised tiles, secondary buttons, form fields |
| `--surface-3` | `#3a3026` | Hover state on `--surface-2` |
| `--surface-inset` | `#221d17` | A section set in from the page, such as the simulator panel |

### Labels

Named after their job, as Apple names its label colours.

| Token | Value | Contrast on ground | Use |
| --- | --- | --- | --- |
| `--label` | `#ebe9e5` | 15.3:1 | Headings and body text |
| `--label-lede` | `#d9d4cc` | 13.0:1 | Lead paragraphs under a heading |
| `--label-2` | `#b8ae9f` | 8.5:1 | Supporting text, captions, table headers. Still 5.9:1 on `--surface-3` |
| `--separator` | `#2e2721` | | Hairlines between rows |
| `--separator-strong` | `#4a4036` | | Outlines that have to be seen |

### Brand

| Token | Value | Use |
| --- | --- | --- |
| `--seal` | `#c2312a` | Primary buttons, the accent tile in a section. White text on it is 5.6:1 |
| `--seal-hover`, `--seal-press` | `#a92a24`, `#8f231e` | Pointer and press states |
| `--seal-deep` | `#7d1e19` | Code wells inside a seal tile |
| `--seal-text` | `#e0574d` | Red text on the dark ground, 4.97:1. Never use `--seal` for text |
| `--on-seal` | `#ffffff` | Text on seal |
| `--on-light`, `--light-hover` | `#3b0e0b`, `#f2e9e1` | The white button inside a seal tile |
| `--gold` | `#c99a3e` | The seal's metal. Used for the Devanagari name in the footer, 7.2:1 |
| `--brass` | `#6e5426` | A background field only, never text |

### Trust states

One fill per trust level and outcome, used the same way on the home page and the dashboard.

| Token | Value | Meaning |
| --- | --- | --- |
| `--level-0` | `#2a231b` | Ask first |
| `--level-1` | `#4a3a1c` | Supervised |
| `--level-2` | `#24361f` | Trusted, and the verify step |
| `--ok` | `#7fb37a` | Passed or allowed, as text and meter fill |
| `--ok-fill` | `#3f6b3c` | The stamp on an allowed receipt |

Denied and refused use the seal colours, so red always means a stop.

### Data series

For charts on the dashboard. The three were checked for colour-blind separation and contrast on `--surface-1`. Assign them in this order and never cycle them. Every chart also has a legend and a table view, so colour never carries meaning alone.

| Token | Value | Series |
| --- | --- | --- |
| `--series-ran` | `#5b9bd5` | Actions that ran |
| `--series-asked` | `#c98f2a` | Actions that asked a person |
| `--series-refused` | `#d9473f` | Actions that were refused |

## Materials

Glass is translucent ground with a background blur and a lift in saturation. Three thicknesses cover every case.

| Token | Value | Use |
| --- | --- | --- |
| `--glass-thin` | ground at 42% | Controls laid over content |
| `--glass` | ground at 58% | The header, the dashboard's role switcher, the footer card |
| `--glass-thick` | ground at 82% | Open menus, which must stay readable over anything |
| `--glass-solid` | `#1d1914` | What every glass becomes when transparency is off |
| `--glass-blur` | `22px` | Blur radius |
| `--glass-saturate` | `170%` | Keeps the colour behind the glass from turning grey |
| `--glass-edge` | warm white at 11% | The hairline outline, and the hover fill for controls on glass |
| `--glass-edge-strong` | warm white at 32% | The outline under higher contrast |
| `--glass-sheen` | an inset 1px highlight | The lit top edge |

Use the `.glass` class to apply all of it at once. It sets the fill, the blur, the outline, the top highlight and the floating shadow. In browsers without `backdrop-filter` it falls back to `--glass-solid`.

Glass is reserved for the navigation layer. A glass content card is a mistake, even when it looks good in a screenshot.

## Shape

### Corner radii

| Token | Value | Use |
| --- | --- | --- |
| `--r-xs` | `6px` | Inline code |
| `--r-sm` | `10px` | Rows, small wells, receipt lines |
| `--r-md` | `16px` | Tiles inside a panel, code blocks, menu items |
| `--r-lg` | `24px` | Tiles and panels |
| `--r-xl` | `32px` | Sections set in from the page, the footer card, the closing block |
| `--r-pill` | `999px` | Buttons, nav links, tabs, chips, the header, meters |

The rule is concentric radii: inner radius equals outer radius minus the padding between the two edges. A `--r-md` tile with 8px of space inside a `--r-lg` panel follows it. When a row of tiles joins into one shape, as the four steps under "One decision, four steps" do, only the outer corners take the larger radius.

### Elevation

Only floating things cast a shadow: the header and the open menu (`--shadow-float`, `--shadow-menu`). The footer card is glass but sits at rest, so it keeps only the lit top edge. Content tiles are flat and separated by space and colour.

Two stacking layers keep floating things in order: `--z-bar` for the header and the sticky role switcher, and `--z-menu` for open menus and the skip link.

## Space

A 4 point base with 8 point steps: `--sp-1` 4px, `--sp-2` 8px, `--sp-3` 12px, `--sp-4` 16px, `--sp-5` 24px, `--sp-6` 32px, `--sp-7` 48px, `--sp-8` 64px.

Three tokens set the page rhythm:

- `--edge` is the page margin, 16px on a phone up to 48px on a wide screen.
- `--gap` is the space between sections, 88px up to 168px.
- `--gap-tile` is the 8px between tiles on a board.

`--target` is 44px, the smallest tap target in either direction. Links inside running sentences are the only exception.

## Type

Two typefaces: Schibsted Grotesk for everything in Latin script (`--font`), and Tiro Devanagari Marathi for the name मोहर (`--deva`). Code uses the system monospace (`--mono`).

| Token | Range | Use |
| --- | --- | --- |
| `--s-display` | 44px to 160px | The page's one `h1` |
| `--s-heading` | 30px to 64px | Section headings |
| `--s-title` | 20px to 28px | Tile titles, level names on small tiles |
| `--s-lead` | 18px to 22px | Lead paragraphs |
| `--s-body` | 16px to 18px | Running text |
| `--s-small` | 14px | Captions, nav links, table text |

Three weights only: `--w-regular` 400, `--w-medium` 500 and `--w-heavy` 800. Headings are heavy with tight negative tracking, and body text is regular.

Two details matter. Headings use `text-wrap: balance` and paragraphs use `text-wrap: pretty`, so no line ends on one orphaned word. Tabular figures go only on numbers that change in place, such as the simulator's counters. On text with commas or colons they widen the punctuation.

## Motion

| Token | Value | Use |
| --- | --- | --- |
| `--dur-fast` | 150ms | Hover and press |
| `--dur` | 250ms | Small state changes |
| `--dur-slow` | 450ms | Sections rising into view, meters filling |
| `--ease` | `cubic-bezier(0.2, 0.8, 0.2, 1)` | Everything. It settles like a damped spring, without overshoot |

Buttons shrink to 98% while pressed. Sections rise 12px from 40% opacity as they scroll into view, so a fast scroll never lands on an empty screen. All of it stops under `prefers-reduced-motion: reduce`.

## Components

### Header

A floating glass capsule (`.bar.glass`), 60px tall, sticky 12px from the top, the same on every page. The GitHub link is the one seal-red action. The current page's link gets the `--glass-edge` fill. Under 900px the links fold into a Menu button whose list opens on thick glass.

### Buttons

| Class | Look | Use |
| --- | --- | --- |
| `.button` | Seal capsule, white text | The one primary action in a view |
| `.button.quiet` | `--surface-2` capsule | Secondary actions |
| `.button.light` | White capsule | The primary action inside a seal tile |
| `.button.quiet.on-seal` | Darker red capsule | A secondary action inside a seal tile |

All are 48px tall. An arrow inside a primary button moves 3px on hover.

### Tiles and boards

A board is a grid of tiles with `--gap-tile` between them, each tile `--r-lg`. The home page uses boards for the receipt fields, the trust levels and the integrations. One tile per board may be seal red.

### Sections set in from the page

A section that needs its own frame, such as the simulator, is a `--surface-inset` panel at `--r-xl`, set in by `--edge` on both sides. Content panels are told apart by fill, never by an outline. Outlines belong to glass.

### Segmented control

The dashboard's role switcher (`.roles.glass`) is a glass capsule holding one capsule per role. The selected role is filled with `--label` and set in `--ground`. It follows the ARIA tabs pattern, with arrow keys, Home and End. Under 760px it fills the row and wraps at `--r-lg`.

### The footer card

The footer is set as the page's last receipt. A glass card at `--r-xl` holds the name in both scripts and a short line, then rows of field and value, separated by space with no rules between them. The field names are literal JSON keys in `<code>`, set like the keys of the receipt shown higher up the page. The values are capsule links. The seal is pressed into the bottom right corner at 12% opacity, cropped by the card. The generated document pages use a one-line version, `.colophon-mini`.

### Tables and charts

Tables have no outer borders. Rows are divided by `--separator` hairlines, headers are `--label-2` at medium weight, and wide tables scroll inside their own wrapper. Charts follow the same rules plus those in the data series section: one axis, a legend, a table view and a hover readout.

## Accessibility

| Setting | What changes |
| --- | --- |
| `prefers-reduced-transparency: reduce` | All three glass thicknesses become `--glass-solid` and the blur turns off |
| `prefers-contrast: more` | Glass turns solid, outlines and separators use the strong values, and `--label-2` brightens to `#d6cdbf` (11.8:1) |
| `prefers-reduced-motion: reduce` | Every transition and animation stops, and smooth scrolling turns off |
| `forced-colors: active` | Glass outlines use the system text colour so panels stay visible |
| No JavaScript | Every section is visible from the start. Only the 3D stamp and the simulator need scripts |

Focus is a 3px ring in `--label` with a 3px offset on every interactive element. The skip link is the first thing on every page.

## Rules

1. Write colours only in `tokens.css`. `styles.css` and `dashboard.css` refer to tokens by name. The e2e test "stylesheets use tokens for every colour" fails otherwise.
2. Use a radius token for every corner. Pick it with the concentric rule.
3. Use glass for navigation only, never for content tiles.
4. One seal-red primary action per view and one seal tile per board.
5. No gradients, gradient text or decorative blobs. The ambient light is the one soft background, and it is a picture.
6. No inline `style` attributes and no inline scripts. The site's content security policy blocks both.
7. Check every new text colour against its surface and write the ratio next to the token.
8. Every chart has a legend and a table view.

## Adding a token

1. Add it to the right group in `site/tokens.css` with a comment that says what it is for, and its contrast ratio if text sits on it.
2. If it is a colour or material, add its swatch to `site/specimen.css` and `site/specimen.html`.
3. Add a row to the matching table on this page.
4. Use it. Never write a raw value in a component and promise to tidy it up later.

## Files

| File | What it holds |
| --- | --- |
| `site/tokens.css` | Every token, plus the reduced transparency and higher contrast overrides |
| `site/styles.css` | The components and page sections for every page |
| `site/dashboard.css` | The dashboard's components, on the same tokens |
| `site/specimen.html`, `site/specimen.css` | The live specimen of every token and component |
| `site/assets/ambient.webp` | The ambient light, made by `tools/logo/ambient.py` |
| `tools/logo/` | The seal, the logo and the brand images |
| `docs/design-system.md` | This page |
