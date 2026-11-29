---
version: alpha
name: Agent2FA Human Minimal
description: Consumer hardware-security calm — a macOS Touch ID confirmation sheet paired with a quiet 1Password popover.
colors:
  canvas: "#F7F7F8"
  surface: "#FFFFFF"
  surface-subtle: "#F3F4F6"
  ink: "#111317"
  ink-secondary: "#4B5563"
  ink-muted: "#636975"
  border: "#E5E7EB"
  border-strong: "#D1D5DB"
  action-primary: "#111827"
  action-primary-hover: "#1F2937"
  on-action-primary: "#FFFFFF"
  accent: "#0D6E5B"
  accent-hover: "#0A5A4A"
  on-accent: "#FFFFFF"
  danger: "#B42318"
  danger-surface: "#FEF3F2"
  danger-border: "#F5C2BE"
  ok: "#15803D"
  warning: "#9A4D09"
typography:
  hero-amount: { fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Display', 'SF Pro Text', 'Segoe UI', system-ui, sans-serif", fontSize: 48px, fontWeight: 700, lineHeight: 1.05, letterSpacing: -0.03em, fontFeature: "'tnum' 1, 'lnum' 1" }
  page-title:  { fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Display', 'SF Pro Text', 'Segoe UI', system-ui, sans-serif", fontSize: 22px, fontWeight: 600, lineHeight: 1.25, letterSpacing: -0.02em }
  prompt:      { fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif", fontSize: 17px, fontWeight: 500, lineHeight: 1.35, letterSpacing: -0.01em }
  section:     { fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif", fontSize: 15px, fontWeight: 600, lineHeight: 1.35, letterSpacing: -0.01em }
  body:        { fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif", fontSize: 14px, fontWeight: 400, lineHeight: 1.5 }
  body-sm:     { fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif", fontSize: 13px, fontWeight: 400, lineHeight: 1.45 }
  caption:     { fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif", fontSize: 12px, fontWeight: 400, lineHeight: 1.4 }
  button:      { fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif", fontSize: 14px, fontWeight: 600, lineHeight: 1.2 }
  mono-detail: { fontFamily: "ui-monospace, 'SFMono-Regular', Menlo, Monaco, Consolas, monospace", fontSize: 12px, fontWeight: 400, lineHeight: 1.5 }
spacing:
  none: 0px
  xs: 4px
  sm: 8px
  md: 12px
  base: 16px
  lg: 20px
  xl: 24px
  2xl: 28px
  3xl: 36px
rounded:
  sm: 6px
  md: 8px
  lg: 10px
  xl: 12px
  sheet: 16px
  full: 9999px
breakpoints:
  popup: 360px
  approve-sheet: 440px
  settings-column: 680px
motion:
  feedback: 120ms
  switch: 150ms
  easing: "cubic-bezier(0.2, 0, 0, 1)"
components:
  button-primary:       { backgroundColor: "{colors.action-primary}", textColor: "{colors.on-action-primary}", typography: "{typography.button}", rounded: "{rounded.lg}", padding: 12px }
  button-primary-hover: { backgroundColor: "{colors.action-primary-hover}", textColor: "{colors.on-action-primary}" }
  button-secondary:     { backgroundColor: "{colors.surface}", textColor: "{colors.ink}", typography: "{typography.button}", rounded: "{rounded.md}", padding: 8px }
  button-danger:        { backgroundColor: "{colors.surface}", textColor: "{colors.danger}", typography: "{typography.button}", rounded: "{rounded.lg}", padding: 12px }
  button-danger-hover:  { backgroundColor: "{colors.danger-surface}", textColor: "{colors.danger}" }
  surface-sheet:        { backgroundColor: "{colors.surface}", textColor: "{colors.ink}", rounded: "{rounded.sheet}", padding: 28px }
  switch-active:        { backgroundColor: "{colors.accent}", textColor: "{colors.on-accent}", rounded: "{rounded.full}" }
---

# Agent2FA Visual & Copy System (`v2 — Human Minimal`)

## Overview

**Concrete Reference:** A macOS Touch ID / Apple Pay confirmation sheet paired with a calm 1Password browser popover and Linear's single-column settings list. Matte paper-white sheets rest on a quiet off-white canvas (`#F7F7F8`), typography stays native and human, and diagnostic metadata disappears behind native disclosures until someone asks for it.

**The Single Signature Element (One Bold Move):** On `approve.html`, the centered confirmation focal point — a giant tabular amount (`48px`, tight `-0.03em` tracking, deep obsidian ink) floating directly between a five-word human prompt (`An AI tried to pay`) and the merchant domain (`checkout.stripe.com`), with zero alert stripes, zero status pills, and zero surrounding sub-boxes. Every other surface stays deliberately quiet so the user can decide in 0.5 seconds.

### Aesthetic Facet Positions (`ui-aesthetics`)

*Bias declaration:* Facet axes are induced from a Latin-centric, high-polish consumer/developer brand corpus (`ui-aesthetics` 2026-07-30). Positions govern visual character; compliance is enforced via WCAG contrast and deterministic gates.

| Axis | Position | Overshoot Guardrail |
|---|---|---|
| `canvas-luminosity` | `light-first` | Never sterile white-on-white; `#F7F7F8` canvas gives `#FFFFFF` sheets quiet edge separation. |
| `accent-economy` | `single-scarce` | Deep obsidian (`#111827`) handles primary CTAs; single emerald (`#0D6E5B`) signals active protection only; danger (`#B42318`) stays strictly on veto/blocked semantics. |
| `chroma-intensity` | `muted` | Zero neon highlights, zero saturated rainbow status pills, zero multi-hue badges. |
| `neutral-temperature` | `neutral` | Clean paper-stone neutral without sepia warmth or clinical blue-slate chill. |
| `typographic-register` | `grotesque-industrial` | Native OS UI sans (`SF Pro` / `Segoe UI`) for instant offline security-sheet trust; never external web fonts in a zero-network extension. |
| `scale-amplitude` | `dramatic` (Approve hero) / `moderate` (Popup & Options) | Giant tabular numeral only on `approve.html`; calm `13px–22px` scale everywhere else. |
| `spatial-density` | `airy` (Approve & Options) / `balanced` (Popup) | Generous vertical breathing room; zero wall-to-wall form grids. |
| `corner-geometry` | `moderate-8-12` | `16px` approval sheet, `12px` settings cards, `10px` primary buttons, `8px` compact controls, `9999px` strictly for toggle tracks and 6px status dots. |
| `imagery-register` | `type-led-none` | Pure typography, 1px hairlines, and the compact shield mark; zero decorative gradients, blobs, or illustrations. |
| `motion-presence` | `restrained` | `120ms–150ms` micro-transitions on controls only; honor `prefers-reduced-motion`. |

---

## Colors

High-contrast neutral ink ramp + one obsidian primary action fill + one restrained emerald protection accent + one calm destructive red. Every text/surface pair is verified at WCAG 2.2 AA (`>= 4.5:1` normal text, `>= 3:1` UI components).

| Role | Token | Value | Background | Verified Contrast |
|---|---|---|---|---|
| Canvas ground | `--bg` | `#F7F7F8` | — | — |
| Elevated surface | `--surface` | `#FFFFFF` | — | — |
| Subtle surface | `--surface-subtle` | `#F3F4F6` | — | — |
| Primary ink | `--ink` | `#111317` | `#FFFFFF` / `#F7F7F8` | `18.59:1` / `17.37:1` |
| Secondary ink | `--ink-secondary` | `#4B5563` | `#FFFFFF` / `#F7F7F8` | `7.56:1` / `7.06:1` |
| Muted ink | `--ink-muted` | `#636975` | `#FFFFFF` / `#F7F7F8` | `5.51:1` / `5.15:1` |
| Hairline divider | `--border` | `#E5E7EB` | `#FFFFFF` | Structural hairline |
| Control border | `--border-strong` | `#D1D5DB` | `#FFFFFF` | Input & button edge |
| Primary CTA | `--action-primary` | `#111827` | `#FFFFFF` text | `17.74:1` |
| Active protection accent | `--accent` | `#0D6E5B` | `#FFFFFF` text | `6.18:1` |
| Destructive / Veto | `--danger` | `#B42318` | `#FFFFFF` / `#FEF3F2` | `6.57:1` / `6.05:1` |
| Status dot (Approved) | `--ok` | `#15803D` | `#FFFFFF` | `5.02:1` |
| Notice (ntfy caution) | `--warning` | `#9A4D09` | `#FFFFFF` | `6.11:1` |

---

## Typography

- **Primary UI face (Latin + CJK):** Native OS UI sans (`-apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Segoe UI", system-ui, sans-serif`). Zero remote font fetches preserves strict zero-backend offline privacy and matches both macOS/Windows system biometric sheets and native Simplified Chinese rendering (`PingFang SC` / `Microsoft YaHei`) without faux italics or negative body tracking on CJK.
- **Tabular numerals:** `font-variant-numeric: tabular-nums lining-nums` on monetary amounts, countdown timers, and timestamps so digits never jitter.
- **Weight discipline (`<= 3` weights per screen):** Regular (`400`), Medium (`500`), Semibold/Bold (`600` on controls/headings, `700` strictly on the `approve.html` hero amount).
- **Monospace restriction:** `ui-monospace` is **banned** on default visible labels, headings, hosts, and status lines. It appears **only** inside collapsed `<details>` technical disclosures (sanitized URL, rule ID, request ID, UTC timestamp, cryptographic parameters).

---

## Decision Budget ("Minimum Information, Maximum Decision")

Assume the user does not know how browser extensions, rules, or cryptography work. Every default screen must present the **minimum information required to make the highest-leverage decision**, collapsing everything else behind native disclosures:

| Surface | Decision the User Makes | Visible Information Budget | Collapsed Behind `<details>` |
|---|---|---|---|
| `approve.html` | Allow once with Touch ID / phone, or Block | 1 plain sentence + giant amount + merchant + 2 decision buttons + optional 1-line Telegram note (`<= 25` EN words / `<= 38` ZH chars) | Button text, sanitized URL, category, rule ID, UTC timestamp, request ID |
| `popup.html` | Pause/resume guard, enable All websites, switch language, open Settings | Protection status + 1-line description + optional 1-line AI session note + All websites row + 1-line channel dot + max 3 recent items (`<= 35` EN words) | None (links to Settings) |
| `options.html` | Configure Touch ID, Telegram, 4 block toggles, All websites, inspect/export/clear Activity | 4 calm single-column decision cards (`Unlock`, `Phone approval`, `What to block`, `Activity`) + 1-line threat summary (`<= 105` EN words) | Security details, Advanced (Slack/ntfy/API base), Custom rules, Full threat model |

---

## Bilingual i18n (`en` & `zh-CN`)

- **Chrome Extension `_locales/`:** `manifest.json` declares `"default_locale": "en"` with `__MSG_extName__`, `__MSG_extDescription__`, and `__MSG_actionTitle__` backed by `public/_locales/en/messages.json` and `public/_locales/zh_CN/messages.json`.
- **Single Runtime Module (`src/shared/i18n.ts`):**
  - Resolution order: preview `?lang=` override (only when `?preview=1`) → persisted `settings.language` (`'en' | 'zh-CN'`) → auto-detect (`chrome.i18n.getUILanguage()` / `navigator.language`, mapping `/^zh/i` to `'zh-CN'`, everything else to `'en'`).
  - Live one-click switcher (`中 / EN` in Popup, `中文 / EN` in Options) updates `<html lang>` and every string immediately without page reload and persists to `chrome.storage.local`.
  - Synchronized across all surfaces: `approve.html`, `popup.html`, `options.html`, content-script status toasts (`guard.ts` via `GET_GUARD_CONFIG` / `GUARD_CONFIG_UPDATED`, preserving N1 storage isolation), and Telegram approval prompts/buttons (`telegram.ts`).
- **Voice Contract (Zero Machine-Translation Tone):** Chinese copy is short, direct, and conversational (`AI 试图付款`, `用 Touch ID 批准`, `拦截`, `保护已开启`, `已发到手机 · 批准后仅本次有效`). Never translate internal engineering terms literally (`带外门栓`, `确定性硬阻断`, `已脱敏事件` are banned).
- **Parity Gate:** `packages/extension/test/i18n.test.ts` enforces 100% key parity and zero empty values between `en` and `zh-CN`.

---

## Layout

- **1 Focal Point Rule:**
  1. **`approve.html` (`max-width: 440px`, centered):** Single focal point = centered human prompt + giant tabular amount + merchant domain, followed by exactly two full-width decision buttons (`Approve with Touch ID` and `Block`). Everything technical (button text, sanitized URL, rule ID, timestamp, request ID) collapses into a single closed `Details` disclosure.
  2. **`popup.html` (`width: 360px`):** Single focal point = protection status (`Protection is on` + one plain sentence) controlled by a crisp header switch, followed by one clean `All websites` row, one muted inline channel summary, and at most 3 recent activity rows with 6px status dots.
  3. **`options.html` (`max-width: 680px`, single-column):** Calm vertical rhythm across 4 sections (`Unlock method`, `Phone approval`, `What to block`, `Activity`). Power-user fields (cryptographic details, Slack/ntfy secondary alerts, API base override, custom allow/block lists, full Threat Model) collapse into native `<details>` disclosures.
- **Spacing rhythm:** `4px` micro-step, `8px` tight group, `12px–16px` control & row rhythm, `24px–28px` section/sheet padding. Enforce `gap(brand -> title) > gap(title -> subtitle)` (`visual-craft` H5).

---

## Elevation & Depth

Flat tonal hierarchy with whisper-quiet 1px hairlines (`#E5E7EB`) instead of heavy shadows, colored left stripes, or cards-inside-cards:
- `approve.html` card: `border: 1px solid rgba(17, 24, 39, 0.08)` + diffused elevation `0 1px 2px rgba(17, 24, 39, 0.04), 0 12px 32px rgba(17, 24, 39, 0.06)`.
- `options.html` section cards: `#FFFFFF` on `#F7F7F8` ground with `1px solid #E5E7EB` hairline and zero drop shadow.
- `popup.html`: pure `#FFFFFF` surface divided strictly by `1px solid #ECEEF1` hairlines — zero inner cards.

---

## Shapes

- `16px`: `approve.html` confirmation sheet.
- `12px`: `options.html` section containers.
- `10px`: primary full-width decision buttons on `approve.html`.
- `8px`: compact buttons, text inputs, selects, and textareas.
- `9999px`: toggle switch tracks and `6px` status dots **only** — never pill badges around status text.

---

## Components

- **Primary CTA (`.btn-primary`):** Solid `#111827`, `#FFFFFF` text, `46px` height on `approve.html` (`36px` compact on `options.html`), `120ms` hover darken to `#1F2937`, `2px solid #0D6E5B` focus-visible ring with `2px` offset.
- **Veto / Destructive CTA (`.btn-danger`):** Crisp `#FFFFFF` surface, `1px solid #F5C2BE` border, `#B42318` text; hover shifts to `#FEF3F2` tint. Calm and unmistakable without alarm fills.
- **Secondary CTA (`.btn-secondary`):** `#FFFFFF` surface, `1px solid #D1D5DB`, `#111317` text; hover `#F9FAFB`.
- **Toggle Switch (`.switch`):** Native button or checkbox-backed `38×22px` capsule; `#0D6E5B` when active, `#D1D5DB` when off, white `18px` thumb with subtle `0 1px 2px rgba(0,0,0,0.18)`.
- **Native Disclosure (`details.disclosure`):** Closed by default, clean summary row with rotating `12px` chevron, zero boxed chrome until expanded.
- **Status Indicator (`.status-dot`):** `6px` circle (`#15803D` approved/ready, `#B42318` blocked, `#9CA3AF` paused/expired) paired with plain sentence-case label (`Approved`, `Blocked`, `Replay blocked`, `Expired`).

---

## Do's and Don'ts

**Meta-rule:** Spend boldness in one place (the giant centered amount on `approve.html`). Keep every other surface whisper-quiet.

### Do
- Keep default visible prose under the **Copy Budget** (50–65% fewer words than v1):
  - `approve.html` default unfolded view: `<= 35 words`
  - `popup.html` default view (excluding dynamic activity items): `<= 40 words`
  - `options.html` default unfolded view (excluding dynamic activity table): `<= 120 words`
- Write in plain human English for non-technical users (`An AI tried to pay`, `Protection is on`, `Approve with Touch ID`, `Block`).
- Tuck every technical identifier, sanitized URL, cryptographic parameter, secondary webhook, and full threat model cleanly into collapsed `<details>` disclosures.
- Maintain WCAG 2.2 AA contrast (`>= 4.5:1`) on every rendered text pair and `>= 3:1` on interactive controls.
- Inspect every rendered screen at `100%` native 2x Retina scale before release (`visual-craft` H14).

### Don't (Zero-Tolerance Visual & Copy Bans)
- **No** dark navy/slate hero header bars or glowing teal uppercase kickers (`AGENT2FA · OUT-OF-BAND GATE`).
- **No** rainbow 4-color uppercase pill badges (`APPROVED`, `DENIED`, `BLOCKED`, `REPLAY DENIED`, `ENROLLED`, `DIRECT API`, `PAYMENT_ACTION`).
- **No** thick colored top/left card stripes or radial background glows.
- **No** cards nested inside cards (collapse boxes; group with whitespace and 1px hairlines).
- **No** 2×2 vanity stat tiles (`GUARDED SCOPE 52+`, `BLOCKED TODAY 2`).
- **No** developer jargon on default unfolded surfaces: ban `OUT-OF-BAND GATE`, `OUT-OF-BAND APPROVAL REQUIRED`, `DNR network hard-block`, `isolated DOM`, `navigator.webdriver`, `MV3`, `REQ ...`, `pay.action.en_keyword`, `Sanitized URL`, `ECDSA P-256`, `UP + UV`, `SHA-256(...)`, `Luhn PAN`, `Sync DNR`, `Fail-closed`, `Zero backend`, `DIRECT API`, `ENROLLED`, `PAYMENT_ACTION`.

---

## Responsive Behavior

- **`360px` (`popup.html`):** Fixed popover width, zero horizontal scroll, clean ellipsis truncation on long hostnames (`min-width: 0` on flex children).
- **`390px–1440px` (`approve.html`):** Centered `440px` sheet with `20px` outer viewport padding; no fixed/sticky overlays that can occlude primary CTA (`visual-craft` H15).
- **`<= 640px` (`options.html`):** 2×2 category toggle grid reflows to single column; activity table scrolls horizontally inside its own wrapper without stretching the page.

---

## Motion

- Micro-transitions only: `background-color`, `border-color`, `color`, and toggle thumb `transform` at `120ms–150ms cubic-bezier(0.2, 0, 0, 1)`.
- Respect `@media (prefers-reduced-motion: reduce)` by disabling transitions globally.

---

## Accessibility

- WCAG 2.2 AA contrast verified on all semantic token pairs (`>= 5.0:1` across all visible copy).
- Explicit `:focus-visible` `2px` outline on every button, toggle, input, link, and `<summary>`.
- Touch/click target height `>= 36px` (`46px` on primary approval actions).
- Preserves native `<details>` keyboard toggle, `<label>` associations, and `aria-pressed` / `aria-checked` states.
