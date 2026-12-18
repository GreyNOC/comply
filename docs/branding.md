# Brand assets, owl usage, and Seshat visual style

Comply is branded with **GreyNOC's owl mark** and, since `0.3.0`, uses the **Seshat dark technical visual system** shared with GreyNOC's [Seshat OSINT app](https://chat.grey-noc.com/osint). The owl is a real brand asset — do not redraw, trace, recolor, or regenerate it with an image model. Always start from the approved GreyNOC owl files and only resize, composite, or embed the original artwork.

## Mark variants

| Variant | File(s) | Use on |
| --- | --- | --- |
| **White owl** | `assets/owl-white.png`, `comply/server/static/owl-white.png` | All Comply console surfaces (now dark): top bar brand, login bar, boot screen, audit system chips, dark banners, and the social preview. |
| **Ink owl** | `assets/owl-ink.png`, `comply/server/static/owl-ink.png` | Non-console light documents or exports, where a dark mark is needed. The console itself uses the white owl. |
| **Owl badge** | `assets/comply-icon-1024.png`, `assets/comply-icon-512.png`, `assets/comply-icon.svg`, `assets/comply-icon.ico`, console icons | App icon, favicon, PWA/Apple touch icons, README header, release notes, and release assets. The dark disc keeps the white owl legible on both light and dark backgrounds. |

The owl badge is the primary standalone icon. The white and ink silhouettes are for placing the owl directly on dark or light UI surfaces without a disc.

Comply keeps its own **owl** identity; do not substitute Seshat's pyramid mark or copy the Seshat wordmark. The family relationship is expressed through the shared top-bar lockup pattern, typography, palette, and control design.

## Where the owl appears

- **Console**
  - Top bar brand lockup and login top bar: white owl (`/static/owl-white.png`) beside `COMPLY`, an `AGENT IAM` tag, and `by GreyNOC`.
  - Boot/loading screen, audit system actor chips, and login hero: white owl on the dark canvas.
  - Favicon: `/static/favicon.svg` (SVG wrapper embedding the real owl badge) plus `/static/favicon.ico`.
- **PWA / home screen**
  - `/static/icons/icon-192.png`
  - `/static/icons/icon-512.png`
  - `/static/icons/icon-maskable-512.png`
  - `/apple-touch-icon.png` and `/static/icons/apple-touch-icon.png`
  - `/manifest.webmanifest` (`theme_color` and `background_color`: `#1d2025`)
- **Repository & release**
  - README header icon (`assets/comply-icon.svg`)
  - Social/release banner (`assets/social-preview.png`, 1200×630, Seshat dark style)
  - Release assets: `comply-icon.svg`, `comply-icon-512.png`, `comply-icon-1024.png`, `comply-icon.ico`, `comply-social-preview.png`
- **Documentation screenshots** in `docs/screenshots/` are generated from the live console so the owl and dark theme stay in sync.

## File map

| Path | Dimensions / type | Notes |
| --- | --- | --- |
| `assets/comply-icon.svg` | SVG with embedded PNG | Canonical README/release owl badge. Works on both themes. |
| `assets/comply-icon-1024.png` | 1024×1024 RGBA | Full-resolution transparent-corner owl badge. |
| `assets/comply-icon-512.png` | 512×512 RGBA | PWA/README/app icon size. |
| `assets/comply-icon.ico` | Multi-size ICO | Windows/legacy favicon. |
| `assets/owl-white.png` | 512×512 RGBA | White owl silhouette for dark surfaces. |
| `assets/owl-ink.png` | 1024×1024 RGBA | Ink owl silhouette for light documents/surfaces. |
| `assets/social-preview.png` | 1200×630 PNG | Comply social/release banner in the Seshat dark style. |
| `comply/server/static/favicon.svg` | SVG with embedded PNG | Served favicon; `aria-label="Comply"`. |
| `comply/server/static/favicon.ico` | Multi-size ICO | Served at `/favicon.ico`. |
| `comply/server/static/owl-white.png` | 512×512 RGBA | Console dark-surface mark (top bar, login, boot, system chips). |
| `comply/server/static/owl-ink.png` | 512×512 RGBA (scaled from the real 1024px ink owl) | Available for light surfaces and docs; not used by the dark console chrome. |
| `comply/server/static/icons/*` | PNG icons | 192, 512, maskable 512, and Apple touch 180. |
| `comply/server/static/site.webmanifest` | JSON manifest | Name/short name, `#1d2025` theme/background colors, three icon entries. |
| `comply/server/static/fonts/` | IBM Plex Sans 400/500/600/700, IBM Plex Mono 400/500 + `ibm-plex-OFL.txt` | Bundled locally for offline use. |
| `comply/server/static/css/seshat-theme.css` | CSS theme | Active Seshat dark visual system, loaded after the legacy base stylesheet. |

## Rules

**Do**

- Use the original GreyNOC owl PNG/SVG assets directly.
- Pick the white owl for dark backgrounds and the ink owl for light documents; use the badge when the background may vary (README, release pages, app icon).
- Keep clear space around the mark of at least 25% of its height.
- Scale proportionally and regenerate derived sizes from the highest-resolution source with high-quality resampling.
- Keep the top-bar lockup close to the Seshat family pattern: white owl → uppercase `COMPLY` wordmark → `AGENT IAM` tag → divider → `by GreyNOC`.
- Keep the owl outside any new container or shield; the existing dark owl badge is the only container.

**Don't**

- Do not redraw the owl, trace it into new geometry, or ask an image generator to create an owl.
- Do not recolor, outline, add gradients/glows inside the mark, crop the eye, or rotate it.
- Do not place the white owl on a light background or the ink owl on a dark background without a contrasting badge.
- Do not replace the owl with a shield, pyramid, or the Seshat mark.
- Do not stretch or squash the aspect ratio.

## Seshat-style visual system

The active console theme lives in **`comply/server/static/css/seshat-theme.css`**, loaded after the legacy layout rules in `styles.css`. It matches the tokens and component language of `chat.grey-noc.com/osint` (`seshat.css`):

| Token | Value | Role |
| --- | --- | --- |
| `--sx-bg` | `#1d2025` | Main canvas and body background |
| `--sx-rail` | `#191c20` | Left navigation rail |
| `--sx-bar` | `#23272d` | Sticky top bar |
| `--sx-card` | `#262a30` | Cards and panels |
| `--sx-card-head` | `#2a2e35` | Card headers, table headers, modal headers |
| `--sx-raised` | `#30353c` | Secondary buttons, active rails, raised chips |
| `--sx-field` | `#1a1d21` | Inputs, code fields, inset surfaces |
| `--sx-canvas` | `#181b1f` | Code/terminal canvases |
| `--sx-line` | `#3a4048` | Primary borders |
| `--sx-line-soft` | `#30353b` | Dividers and subtle borders |
| `--sx-ink` | `#eef1f4` | Primary text |
| `--sx-sub` | `#b4bbc5` | Secondary text |
| `--sx-muted` | `#8f97a3` | Muted labels and metadata |
| `--sx-faint` | `#99a1ae` | Faint metadata (WCAG AA-tuned; ≥5:1 on all Seshat surfaces) |
| `--sx-blue` / `--sx-blue-deep` / `--sx-blue-ink` | `#4c90f0` / `#2d72d2` / `#8abbff` | Primary actions, links, focus, active rail bar |
| `--sx-green` | `#3dba7a` | Allowed / success / online |
| `--sx-amber` | `#ec9a3c` | Approval required / warning |
| `--sx-red` | `#e76a6e` | Denied / danger / lockdown |

Design characteristics:

- **Typography:** IBM Plex Sans for UI and headings (600 weight, tight tracking for page titles), IBM Plex Mono for IDs, code, metadata, table headers, and compact labels. Local `@font-face` declarations only — no external font requests.
- **Layout:** 48px sticky top bar; 220px dark left rail with grouped navigation, 32px rows, and a 2px blue active bar; compact 4px-radius cards with 1px borders and no decorative gradients or glows.
- **Controls:** 30px buttons with 3px radii; primary actions in Seshat blue (`#2d72d2`); secondary actions in raised charcoal; danger actions in muted red. Inputs use the inset field color with blue focus rings.
- **Status:** compact rectangular badges and monospace chips (3px radius) in green/amber/red/blue/violet tints over dark surfaces.
- **Login:** a top-bar brand lockup above a dark grid canvas; bold sans headline with blue accent, a Seshat-style live authorization window, and a bordered sign-in card.
- **Accessibility:** high-contrast text on dark surfaces, visible blue focus outlines, semantic HTML preserved, and responsive layouts down to 390px.

See [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) for IBM Plex font licensing.

## Social preview

`assets/social-preview.png` is a 1200×630 composition in the Seshat dark style for GitHub/Open Graph previews and release pages:

- Charcoal (`#1d2025` / `#23272d`) field with subtle technical grid, a thin status-color accent bar, and a blue headline accent.
- White owl mark at the top-left lockup beside uppercase **COMPLY**, an `AGENT IAM` tag, and `by GreyNOC`.
- Bold IBM Plex Sans headline: “Identity and guardrails for AI agents.”
- IBM Plex Sans subline describing short-lived credentials, policy guardrails, human approvals, lockdown, and hash-chained audit.
- IBM Plex Mono feature chips and `github.com/GreyNOC/comply`.

Regenerate it from the real `owl-white.png`, bundled WOFF2 fonts, and the layout description above if copy changes.

## Favicon and PWA implementation

- `comply/server/static/index.html` declares the SVG favicon, ICO fallback, Apple touch icon, `/manifest.webmanifest`, `color-scheme: dark`, theme color `#1D2025`, and loads `styles.css` followed by `seshat-theme.css`.
- `comply/server/static/site.webmanifest` references `/static/icons/icon-192.png`, `/static/icons/icon-512.png`, and `/static/icons/icon-maskable-512.png`; `theme_color` and `background_color` are `#1d2025`.
- `comply/server/routes_web.py` serves `/favicon.ico`, `/apple-touch-icon.png`, and `/manifest.webmanifest` with explicit MIME types.
- Static assets under `fonts/`, `icons/`, and `owl-*` are served with one-day cache headers (`Cache-Control: public, max-age=86400`).
- Automated tests in `tests/test_control_plane_api.py` verify the HTML links, manifest JSON/MIME, owl assets, caching, IBM Plex font assets, the Seshat theme stylesheet, and that `favicon.svg` embeds the real owl rather than a shield.

## Release asset checklist

When cutting a release, include these owl files alongside the Python artifacts and checksums:

- [ ] `comply-icon.svg`
- [ ] `comply-icon-512.png`
- [ ] `comply-icon-1024.png`
- [ ] `comply-icon.ico`
- [ ] `comply-social-preview.png`
- [ ] `SHA256SUMS.txt` covering every attached file
- [ ] Release notes header referencing the owl icon and social preview at the tag URL
- [ ] Screenshots regenerated from the current console so the dark Seshat theme and owl mark match

If GreyNOC updates the master owl artwork, copy the new files from the GreyNOC brand icons directory, regenerate the derived sizes and embedded SVGs/ICO, update screenshots and social preview, and rerun the brand tests and browser checks.
