# Brand assets and owl usage

Comply is branded with **GreyNOC's owl mark**. The owl is a real brand asset — do not redraw, trace, recolor, or regenerate it with an image model. Always start from the approved GreyNOC owl files and only resize, composite, or embed the original artwork.

## Mark variants

| Variant | File(s) | Use on |
| --- | --- | --- |
| **White owl** | `assets/owl-white.png`, `comply/server/static/owl-white.png` | Dark surfaces: console sidebar, login hero, dark banners, social preview. |
| **Ink owl** | `assets/owl-ink.png`, `comply/server/static/owl-ink.png` | Light surfaces: boot screen, mobile login header, audit system chips, light documents. |
| **Owl badge** | `assets/comply-icon-1024.png`, `assets/comply-icon-512.png`, `assets/comply-icon.svg`, `assets/comply-icon.ico`, console icons | App icon, favicon, PWA/Apple touch icons, README header, release notes and release assets. The dark disc keeps the white owl legible on both light and dark backgrounds. |

The owl badge is the primary standalone icon. The white and ink silhouettes are for placing the owl directly on dark or light UI surfaces without a disc.

## Where the owl appears

- **Console**
  - Dark sidebar brand and login hero: white owl (`/static/owl-white.png`).
  - Boot screen, mobile login brand, audit system actor chips: ink owl (`/static/owl-ink.png`).
  - Favicon: `/static/favicon.svg` (SVG wrapper embedding the real owl badge) plus `/static/favicon.ico`.
- **PWA / home screen**
  - `/static/icons/icon-192.png`
  - `/static/icons/icon-512.png`
  - `/static/icons/icon-maskable-512.png`
  - `/apple-touch-icon.png` and `/static/icons/apple-touch-icon.png`
  - `/manifest.webmanifest`
- **Repository & release**
  - README header icon (`assets/comply-icon.svg`)
  - Social/release banner (`assets/social-preview.png`, 1200×630)
  - Release assets: `comply-icon.svg`, `comply-icon-512.png`, `comply-icon-1024.png`, `comply-icon.ico`, `comply-social-preview.png`
- **Documentation screenshots** in `docs/screenshots/` are generated from the live console so the owl stays in sync.

## File map

| Path | Dimensions / type | Notes |
| --- | --- | --- |
| `assets/comply-icon.svg` | SVG with embedded PNG | Canonical README/release owl badge. Works on both themes. |
| `assets/comply-icon-1024.png` | 1024×1024 RGBA | Full-resolution transparent-corner owl badge. |
| `assets/comply-icon-512.png` | 512×512 RGBA | PWA/README/app icon size. |
| `assets/comply-icon.ico` | Multi-size ICO | Windows/legacy favicon. |
| `assets/owl-white.png` | 512×512 RGBA | White owl silhouette for dark surfaces. |
| `assets/owl-ink.png` | 1024×1024 RGBA | Ink owl silhouette for light surfaces. |
| `assets/social-preview.png` | 1200×630 PNG | Comply social/release banner. |
| `comply/server/static/favicon.svg` | SVG with embedded PNG | Served favicon; `aria-label="Comply"`. |
| `comply/server/static/favicon.ico` | Multi-size ICO | Served at `/favicon.ico`. |
| `comply/server/static/owl-white.png` | 512×512 RGBA | Console dark-surface mark. |
| `comply/server/static/owl-ink.png` | 512×512 RGBA (scaled from the real 1024px ink owl) | Console light-surface mark. |
| `comply/server/static/icons/*` | PNG icons | 192, 512, maskable 512, and Apple touch 180. |
| `comply/server/static/site.webmanifest` | JSON manifest | Name/short name, theme colors, three icon entries. |

## Rules

**Do**

- Use the original GreyNOC owl PNG/SVG assets directly.
- Pick the white owl for dark backgrounds and the ink owl for light backgrounds; use the badge when the background may vary (README, release pages, app icon).
- Keep clear space around the mark of at least 25% of its height.
- Scale proportionally and regenerate derived sizes from the highest-resolution source with high-quality resampling.
- Keep the Comply wordmark set in the UI font (Inter, 700 weight, tight tracking) beside the owl; do not place the owl inside a new shield, hexagon, or other container.

**Don't**

- Do not redraw the owl, trace it into new geometry, or ask an image generator to create an owl.
- Do not recolor, outline, add gradients/glows inside the mark, crop the eye, or rotate it.
- Do not place the white owl on a light background or the ink owl on a dark background without a contrasting badge.
- Do not replace the owl with a shield or put the owl inside a shield.
- Do not stretch or squash the aspect ratio.

## Comply UI palette (surrounding system)

The owl is the constant; Comply's UI palette comes from the console design system (`comply/server/static/css/styles.css`):

| Token | Value | Role |
| --- | --- | --- |
| Ink | `#0f1b17` | Sidebar, primary text, dark surfaces |
| Paper | `#f4f2ec` | Console background |
| Surface | `#ffffff` | Cards |
| Green | `#17795a` | Primary actions |
| Lime | `#c8f169` | Accent / highlights (not used to recolor the owl) |
| Red | `#bf423b` | Denial, danger, lockdown |

Typography is bundled locally: **Inter** for UI, **Instrument Serif** for display headlines, and **JetBrains Mono** for code and IDs. See [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) for font licenses.

## Social preview

`assets/social-preview.png` is a 1200×630 composition designed for GitHub/Open Graph previews and release pages:

- Deep green gradient with subtle grid and concentric rings.
- White owl mark at the top-left lockup beside **Comply** and an `AGENT IAM` tag.
- Large pale owl watermark on the right, using the real white owl at low opacity.
- Instrument Serif headline: “Identity and guardrails for AI agents.”
- Inter subline describing credentials, guardrails, approvals, and audit.
- JetBrains Mono feature chips and `github.com/GreyNOC/comply`.

Regenerate it from the real `owl-white.png`, bundled WOFF2 fonts, and the layout description above if copy changes.

## Favicon and PWA implementation

- `comply/server/static/index.html` declares the SVG favicon, ICO fallback, Apple touch icon, and `/manifest.webmanifest`.
- `comply/server/static/site.webmanifest` references `/static/icons/icon-192.png`, `/static/icons/icon-512.png`, and `/static/icons/icon-maskable-512.png`; theme color `#0f1b17`.
- `comply/server/routes_web.py` serves `/favicon.ico`, `/apple-touch-icon.png`, and `/manifest.webmanifest` with explicit MIME types.
- Static assets under `fonts/`, `icons/`, and `owl-*` are served with one-day cache headers (`Cache-Control: public, max-age=86400`).
- Automated tests in `tests/test_control_plane_api.py` verify the HTML links, manifest JSON/MIME, owl assets, caching, and that `favicon.svg` embeds the real owl rather than a shield.

## Release asset checklist

When cutting a release, include these owl files alongside the Python artifacts and checksums:

- [ ] `comply-icon.svg`
- [ ] `comply-icon-512.png`
- [ ] `comply-icon-1024.png`
- [ ] `comply-icon.ico`
- [ ] `comply-social-preview.png`
- [ ] `SHA256SUMS.txt` covering every attached file
- [ ] Release notes header referencing the owl icon and social preview at the tag URL
- [ ] Screenshots regenerated from the current console so the owl mark matches

If GreyNOC updates the master owl artwork, copy the new files from the GreyNOC brand icons directory, regenerate the derived sizes and embedded SVGs/ICO, update screenshots and social preview, and rerun the brand tests and browser checks.
