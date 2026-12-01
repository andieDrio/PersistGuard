# Design System Master File

> **LOGIC:** When building a specific page, first check `design-system/pages/[page-name].md`.
> If that file exists, its rules **override** this Master file.
> If not, strictly follow the rules below.

---

**Project:** PersistGuard Advanced XDR — Enterprise SOC Analyst Workstation
**Generated:** 2026-12-01
**Category:** Cybersecurity Platform / XDR / SOC Analytics
**Design Dials:** Variance 3/10 (Minimal, structured) | Motion 1/10 (Subtle) | Density 7/10 (Compact analyst workspace)
**Authority:** `Standard_UIUX.md` remains the project-wide source of truth.

---

## Global Rules

### Color Palette

| Role | Hex | CSS Variable |
|------|-----|--------------|
| Primary | `#174F37` | `--green` |
| On Primary | `#FFFFFF` | `--on-primary` |
| Secondary | `#53645D` | `--muted` |
| Accent / Focus | `#37845C` | `--focus-ring` |
| Background | `#F5F7F5` | `--page` |
| Foreground | `#182723` | `--ink` |
| Card / Surface | `#FFFFFF` | `--surface` |
| Muted Surface | `#F2F6F3` | `--surface-muted` |
| Muted Text | `#53645D` | `--muted` |
| Border | `#E1E8E3` | `--line` |
| Strong Border | `#CBD9D0` | `--border-strong` |
| Success | `#216642` | `--success-ink` |
| Warning | `#805611` | `--warning-ink` |
| Critical / Error | `#92352E` | `--danger-ink` |
| On Destructive | `#FFFFFF` | `--on-destructive` |

**Color Notes:** Existing PersistGuard light analyst workspace; restrained green identity and semantic severity colors. Do not substitute neon green, decorative gradients, or dark HUD styling.

### Typography

- **Heading Font:** Inter Variable / Inter
- **Body Font:** Inter Variable / Inter
- **Evidence Font:** System monospace (Cascadia Mono, Consolas, ui-monospace)
- **Mood:** precise, calm, professional, analyst-first, evidence-dense
- **Implementation:** Use the locally bundled/system Inter stack already defined in `dashboard/app/styles.css`; do not add a remote font dependency for this update.

**Typography scale:** Page title 27–36px, section title 15–17px, body 14–16px, table and helper labels 12–13px, identifiers/paths 11–12px monospace. Essential evidence must wrap; avoid ellipsis without a full-value inspection path.

### Spacing Variables

*Density: 7/10 — Standard*

| Token | Value | Usage |
|-------|-------|-------|
| `--space-1` | `4px` | Base spacing unit |
| `--space-2` | `8px` | Inline gaps, icon spacing |
| `--space-3` | `12px` | Compact card/filter gaps |
| `--space-4` | `16px` | Standard panel padding |
| `--space-6` | `24px` | Major section spacing |
| `--space-8` | `32px` | Page-level separation |

Use 12–16px gaps for data-rich dashboard cards and filter groups. Avoid 48–64px padding in operational workspaces.

### Shadow Depths

| Level | Value | Usage |
|-------|-------|-------|
| `--shadow-sm` | `0 1px 2px rgba(0,0,0,0.05)` | Subtle lift |
| `--shadow-md` | `0 4px 6px rgba(0,0,0,0.1)` | Cards, buttons |
| `--shadow-lg` | `0 10px 15px rgba(0,0,0,0.1)` | Modals, dropdowns |
| `--shadow-xl` | `0 20px 25px rgba(0,0,0,0.15)` | Hero images, featured cards |

---

## Component Specs

### Buttons

```css
/* Primary Button — matches dashboard .button.primary */
.button.primary {
  min-height: 40px;
  padding: 9px 16px;
  border: 1px solid #174F37;
  border-radius: 7px;
  background: #174F37;
  color: #FFFFFF;
  font: inherit;
  font-weight: 650;
  cursor: pointer;
}

.button.primary:hover:not(:disabled) { background: #123F2C; }

/* Secondary Button — quiet bordered action */
.button {
  min-height: 36px;
  padding: 8px 12px;
  border: 1px solid #D9E2DC;
  border-radius: 7px;
  background: #FFFFFF;
  color: #2A4036;
  font: inherit;
  font-weight: 650;
  cursor: pointer;
}

button:disabled { cursor: not-allowed; opacity: .65; }
:focus-visible { outline: 2px solid #37845C; outline-offset: 3px; }
```

### Cards

```css
.panel {
  min-width: 0;
  border: 1px solid #E1E8E3;
  border-radius: 10px;
  padding: 12px 16px;
  background: #FFFFFF;
  box-shadow: 0 1px 2px #1F3D3008;
}

.panel-interactive:hover {
  border-color: #CBD9D0;
  background: #F8FBF8;
}

/* Use compact content-first grids; do not force all panels to equal height. */
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
```

### Inputs

```css
.input {
  padding: 12px 16px;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  font-size: 16px;
  transition: border-color 200ms ease;
}

.input:focus {
  border-color: #00FF41;
  outline: none;
  box-shadow: 0 0 0 3px #00FF4120;
}
```

### Modals

```css
.modal-overlay {
  background: rgba(0, 0, 0, 0.5);
  backdrop-filter: blur(4px);
}

.modal {
  background: white;
  border-radius: 16px;
  padding: 32px;
  box-shadow: var(--shadow-xl);
  max-width: 500px;
  width: 90%;
}
```

---

## Style Guidelines

**Style:** Minimalism & Swiss Style

**Keywords:** Clean, simple, spacious, functional, white space, high contrast, geometric, sans-serif, grid-based, essential

**Best For:** Enterprise apps, dashboards, documentation sites, SaaS platforms, professional tools

**Key Effects:** Subtle hover (200-250ms), smooth transitions, sharp shadows if any, clear type hierarchy, fast loading

### Page Pattern

**Pattern Name:** Real-Time / Operations Landing

- **Conversion Strategy:** Offer a demo or sandbox and show trust signals. Label telemetry as live only when backed by a current source, with update time and stale state. Provide pause/hide or update-frequency controls for tickers and previews, stop offscreen/hidden work, support keyboard controls, and render a static final snapshot under reduced motion.
- **CTA Placement:** Primary CTA in nav + After metrics
- **Section Order:** Hero (product + live preview or status) > Key metrics/indicators > How it works > CTA (Start trial / Contact)

---

## Motion

**Scroll Reveal** (Subtle) — Trigger: scroll (viewport enter) | Duration: 300-400ms | Easing: `power1.out`

```js
gsap.from(el, { opacity: 0, y: 12, duration: 0.35, ease: 'power1.out', scrollTrigger: { trigger: el, start: 'top 90%', toggleActions: 'play none none reverse' } });
```

**Framework notes:** Requires the ScrollTrigger plugin registered once via gsap.registerPlugin(ScrollTrigger); Use matchMedia('(prefers-reduced-motion: reduce)') to skip non-essential motion and render the final state immediately

- ✅ Keep the y offset small (8-16px) so it reads as a fade, not a slide
- ❌ Don't reveal below-the-fold content needed for SEO/crawlers as invisible-by-default without a no-JS fallback
- ⚡ toggleActions 'play none none reverse' avoids re-triggering on every scroll direction change

---

## Anti-Patterns (Do NOT Use)

- ❌ Light mode
- ❌ Poor data viz

### Additional Forbidden Patterns

- ❌ **Emojis as icons** — Use SVG icons (Heroicons, Lucide, Simple Icons)
- ❌ **Missing cursor:pointer** — All clickable elements must have cursor:pointer
- ❌ **Layout-shifting hovers** — Avoid scale transforms that shift layout
- ❌ **Low contrast text** — Maintain 4.5:1 minimum contrast ratio
- ❌ **Instant state changes** — Always use transitions (150-300ms)
- ❌ **Invisible focus states** — Focus states must be visible for a11y

---

## Pre-Delivery Checklist

Before delivering any UI code, verify:

- [ ] No emojis used as icons (use SVG instead)
- [ ] All icons from consistent icon set (Heroicons/Lucide)
- [ ] `cursor-pointer` on all clickable elements
- [ ] Hover states with smooth transitions (150-300ms)
- [ ] Light mode: text contrast 4.5:1 minimum
- [ ] Focus states visible for keyboard navigation
- [ ] `prefers-reduced-motion` respected
- [ ] Responsive: 375px, 768px, 1024px, 1440px
- [ ] No content hidden behind fixed navbars
- [ ] No horizontal scroll on mobile
