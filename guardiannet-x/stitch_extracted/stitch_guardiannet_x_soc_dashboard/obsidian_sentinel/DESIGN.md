---
name: Obsidian Sentinel
colors:
  surface: '#0b1326'
  surface-dim: '#0b1326'
  surface-bright: '#31394d'
  surface-container-lowest: '#060e20'
  surface-container-low: '#131b2e'
  surface-container: '#171f33'
  surface-container-high: '#222a3d'
  surface-container-highest: '#2d3449'
  on-surface: '#dae2fd'
  on-surface-variant: '#bbc9cd'
  inverse-surface: '#dae2fd'
  inverse-on-surface: '#283044'
  outline: '#859397'
  outline-variant: '#3c494c'
  surface-tint: '#2fd9f4'
  primary: '#8aebff'
  on-primary: '#00363e'
  primary-container: '#22d3ee'
  on-primary-container: '#005763'
  inverse-primary: '#006877'
  secondary: '#45dfa4'
  on-secondary: '#003825'
  secondary-container: '#00bd85'
  on-secondary-container: '#00452e'
  tertiary: '#ffd785'
  on-tertiary: '#402d00'
  tertiary-container: '#f2b719'
  on-tertiary-container: '#654a00'
  error: '#ffb4ab'
  on-error: '#690005'
  error-container: '#93000a'
  on-error-container: '#ffdad6'
  primary-fixed: '#a2eeff'
  primary-fixed-dim: '#2fd9f4'
  on-primary-fixed: '#001f25'
  on-primary-fixed-variant: '#004e5a'
  secondary-fixed: '#68fcbf'
  secondary-fixed-dim: '#45dfa4'
  on-secondary-fixed: '#002114'
  on-secondary-fixed-variant: '#005137'
  tertiary-fixed: '#ffdf9f'
  tertiary-fixed-dim: '#f9bd22'
  on-tertiary-fixed: '#261a00'
  on-tertiary-fixed-variant: '#5c4300'
  background: '#0b1326'
  on-background: '#dae2fd'
  surface-variant: '#2d3449'
typography:
  headline-xl:
    fontFamily: Geist
    fontSize: 36px
    fontWeight: '600'
    lineHeight: 44px
    letterSpacing: -0.02em
  headline-xl-mobile:
    fontFamily: Geist
    fontSize: 28px
    fontWeight: '600'
    lineHeight: 36px
    letterSpacing: -0.01em
  headline-lg:
    fontFamily: Geist
    fontSize: 24px
    fontWeight: '600'
    lineHeight: 32px
    letterSpacing: -0.015em
  headline-md:
    fontFamily: Geist
    fontSize: 18px
    fontWeight: '500'
    lineHeight: 26px
    letterSpacing: -0.01em
  headline-sm:
    fontFamily: Geist
    fontSize: 15px
    fontWeight: '500'
    lineHeight: 22px
  body-lg:
    fontFamily: Geist
    fontSize: 15px
    fontWeight: '400'
    lineHeight: 24px
  body-md:
    fontFamily: Geist
    fontSize: 13px
    fontWeight: '400'
    lineHeight: 20px
  body-sm:
    fontFamily: Geist
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 18px
  label-lg:
    fontFamily: JetBrains Mono
    fontSize: 13px
    fontWeight: '500'
    lineHeight: 18px
    letterSpacing: 0.02em
  label-md:
    fontFamily: JetBrains Mono
    fontSize: 11px
    fontWeight: '500'
    lineHeight: 16px
    letterSpacing: 0.04em
  label-sm:
    fontFamily: JetBrains Mono
    fontSize: 10px
    fontWeight: '400'
    lineHeight: 14px
    letterSpacing: 0.06em
rounded:
  sm: 0.125rem
  DEFAULT: 0.25rem
  md: 0.375rem
  lg: 0.5rem
  xl: 0.75rem
  full: 9999px
spacing:
  gutter: 1rem
  gutter-lg: 1.5rem
  margin: 1rem
  margin-lg: 1.5rem
  margin-xl: 2rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 0.75rem
  space-lg: 1rem
  space-xl: 1.5rem
---

## Brand & Style

The design system projects mission-critical vigilance, surgical precision, and uncompromised command authority. Tailored for Tier-3 SOC analysts, threat hunters, and Chief Information Security Officers (CISOs), the interface eliminates cognitive clutter while delivering rapid situational awareness across massive cloud footprints, zero-day CVE sweeps, and identity telemetry.

The aesthetic fuses **Modern Technical Minimalism** with **Tactical High-Density Utility**, drawing inspiration from high-velocity developer workspaces and advanced telemetry platforms:
- **Obsidian Dark Canvas:** Deep, low-fatigue midnight-blue hues provide a high-contrast foundation that makes anomalous state indicators immediately apparent.
- **Surgical Micro-Details:** 1px perimeter borders, directional hairline dividers, and micro-indicator LEDs replace bulky visual containers.
- **Data-Dense Telemetry:** Dense grids of monospace tabular data paired with refined grotesque typography create an uncluttered, authoritative terminal aesthetic.
- **High-Signal Color Grammar:** Strategic luminous accents against an ink-black background map directly to kill-chain severity tiers and live network activity.

## Colors

The palette operates under strict semantic discipline to maintain cognitive clarity during high-severity threat incidents:

- **Canvas & Surface Architecture:**
  - Base Ground: `#070D1A` (Deep Obsidian-Navy Canvas).
  - Elevated Container / Card Surface: `#0F172A` (Tactical Slate).
  - Elevated Hover / Interactive Surface: `#1E293B` (High-density Slate).
  - Structural Hairline Borders: `#1E293B` (Base), `#334155` (Active/Hover), and `#0284C7` (Telemetry Accent Focus).
  - Overlay Fill / Modal Sheet: `rgba(15, 23, 42, 0.85)` with `backdrop-filter: blur(12px)`.

- **Semantic Role Accents:**
  - **Telemetry, Topology & Active Scanning (Primary):** Cyan `#22D3EE` (Muted: `rgba(34, 211, 238, 0.12)`). Used for cloud infrastructure graphs, live agent heartbeats, and analytical wireframes.
  - **Verified Defenses & Compliance (Secondary):** Emerald `#34D399` (Muted: `rgba(52, 211, 153, 0.12)`). Signifies active agent protection, passing zero-trust policies, and remediated CVEs.
  - **Advisory & Lateral Probe Simulations (Tertiary):** Amber `#FBBF24` (Muted: `rgba(251, 191, 36, 0.12)`). Highlights drift warnings, lateral movement indicators, and unauthenticated service calls.
  - **Critical Breach & Kill-Chain Alerting:** Rose `#FB7185` (Muted: `rgba(251, 113, 133, 0.15)`). Reserved strictly for active exploits, compromised credentials, and critical-tier vulnerabilities.

- **Text & Foreground Metrics:**
  - Primary Text: `#F8FAFC` (Slate 50) for maximum legibility of values and titles.
  - Secondary Text: `#94A3B8` (Slate 400) for labels, units, and timestamps.
  - Tertiary / Muted Text: `#64748B` (Slate 500) for structural table headers and inactive controls.

## Typography

The typography system relies on a functional hierarchy pairing Geist for clear interface layout with JetBrains Mono for exact telemetry readouts:

- **Executive & Interface Hierarchy (Geist):** Clean, neo-grotesque structural typography optimized for dense user interface layouts. Headings employ subtle negative letter spacing to lock titles tightly into grid panels, while body copy ensures effortless scanning across alert logs and remediation reports.
- **Tabular & Code Readouts (JetBrains Mono):** Dedicated to IP addresses, SHA-256 hashes, port mapping, CVE identifiers, system timestamps, and tabular counters. Monospace character widths guarantee strict vertical alignment across log streams, telemetry tables, and latency tickers.
- **Casing Protocol:** System metric labels and threat severity tags default to uppercase with tracking (`letter-spacing: 0.04em` to `0.06em`) in `label-sm` and `label-md` to reinforce tactical legibility.

## Layout & Spacing

The layout model uses a multi-tier responsive fluid grid anchored by strict enterprise data density:

- **Grid Architecture:**
  - Desktop / Command Deck (1440px+): 12-column or 16-column continuous fluid layout with `1.5rem` gutters and `2rem` outer edge margins. Supports 3-tier sidebars (collapsed icon rail, triage feed panel, and central workspace).
  - Workstation / Laptop (1024px – 1439px): 12-column grid with `1rem` gutters and `1.5rem` margins. Auxiliary drawer panels compress into toggleable sliding overlays.
  - Incident Mobile / Tablet (<1023px): 4-column layout with `1rem` margins and `1rem` gutters. Multi-stream log monitors collapse into tabbed single-column feeds.
- **Rhythm & Compaction:** Spacing tokens prioritize information density over decorative whitespace. Component padding adheres to a compact 4px baseline (`0.25rem` steps), locking data cards to `space-md` (`0.75rem`) internal padding to maximize simultaneous viewport metrics.

## Elevation & Depth

Visual depth is achieved through structural tonal layering, micro-hairlines, and selective edge illumination rather than heavy dropshadows:

- **Surface Tiers:**
  - **Ground Zero (`#070D1A`):** The persistent backdrop of the application.
  - **Tier-1 Layer (`#0F172A`):** Dashboard tiles, monitoring cards, and persistent inspector rails. Defined by a crisp `1px solid #1E293B` perimeter.
  - **Tier-2 Layer (`#1E293B`):** Hovered cards, selected telemetry nodes, and dropdown menus.
  - **Tier-3 Floating Layer (`rgba(15, 23, 42, 0.95)`): Modal diagnostics, command palettes, and threat runbooks with `backdrop-filter: blur(16px)` and perimeter border `1px solid rgba(255, 255, 255, 0.1)`.
- **Specular Edge Highlights:** High-priority cards feature an inner hairline highlight: `box-shadow: inset 0 1px 0 0 rgba(255, 255, 255, 0.05)`.
- **Luminescent Status Shadows:** Reserved strictly for active alerts and status nodes:
  - Critical Node Glow: `0 0 12px rgba(251, 113, 133, 0.35)`
  - Active Telemetry Stream Glow: `0 0 12px rgba(34, 211, 238, 0.35)`
  - Secured Perimeter Glow: `0 0 12px rgba(52, 211, 153, 0.35)`

## Shapes

The interface employs a **Soft Technical (`1`)** shape language with precise, restrained radiuses:
- Base elements (buttons, inputs, tactical badges, table containers) use `rounded` (`0.25rem` / 4px).
- Panel containers, command consoles, and diagnostic cards use `rounded-lg` (`0.5rem` / 8px).
- High-level modals and floating command HUDs use `rounded-xl` (`0.75rem` / 12px).
- Status indicator pips, avatar fallbacks, and connection graph endpoints are fully circular (`rounded-full`).
- Pill containers are banned across dashboard content to preserve the structured, high-density terminal feel.

## Components

### Buttons
- **Primary (Execute / Remediate):** Solid `#22D3EE` background with deep `#070D1A` text in `label-md` weight. Subtle cyan glow on hover (`box-shadow: 0 0 16px rgba(34, 211, 238, 0.4)`).
- **Secondary (Triage / Inspect):** Background `#0F172A`, 1px border in `#1E293B`, foreground text `#F8FAFC`. On hover, border shifts to `#334155` with background `#1E293B`.
- **Destructive / Containment (Isolate Host / Revoke Credentials):** Crimson surface `rgba(251, 113, 133, 0.1)`, 1px border `rgba(251, 113, 133, 0.3)`, text `#FB7185`. Hover triggers solid `#FB7185` background with `#070D1A` text.
- **Height & Padding:** Standard height is 32px (`space-sm` vertical, `space-md` horizontal) with `0.25rem` corner radius.

### Chips & Tactical Badges
- Built with `label-sm` monospace text and a height of 20px.
- **Critical (CVE Severity / Active Breach):** `background: rgba(251, 113, 133, 0.12)`, `color: #FB7185`, `border: 1px solid rgba(251, 113, 133, 0.3)`. Features a 6px pulsing LED indicator pip.
- **Warning (Lateral Recon / Port Probe):** `background: rgba(251, 191, 36, 0.12)`, `color: #FBBF24`, `border: 1px solid rgba(251, 191, 36, 0.3)`.
- **Verified (Defense Enforced):** `background: rgba(52, 211, 153, 0.12)`, `color: #34D399`, `border: 1px solid rgba(52, 211, 153, 0.3)`.
- **Telemetry / Network Info:** `background: rgba(34, 211, 238, 0.08)`, `color: #22D3EE`, `border: 1px solid rgba(34, 211, 238, 0.2)`.

### Cards & Panels
- Background `#0F172A`, 1px solid border `#1E293B`, corner radius `0.5rem` (`rounded-lg`).
- Header bars are partitioned by a `1px solid #1E293B` bottom border, integrating an icon, title in `headline-sm`, and tabular status counters aligned right.
- High-priority cards feature an active top hairline border in semantic status color (`#22D3EE`, `#FB7185`, or `#FBBF24`).

### Data Tables & Log Streams
- Alternating row styling: Default row `#0F172A`, alternating row `rgba(15, 23, 42, 0.5)`. Row height is locked to 36px for high density.
- Cell dividers: 1px bottom border in `#1E293B`.
- Header: Text in `label-sm` (`#64748B`), uppercase, tracking `0.06em`, border-bottom `1px solid #334155`.
- Active / Selected Row: Border-left `2px solid #22D3EE`, background `rgba(34, 211, 238, 0.04)`.

### Input Fields & Command Palettes
- Surface: `#070D1A`, border: `1px solid #1E293B`, typography: `JetBrains Mono` at `13px`.
- Active Focus: Border `#22D3EE`, outer ring `0 0 0 1px #22D3EE`.
- Integrated search inputs display hotkey indicators (`⌘K`, `/`) styled with `label-sm` bordered tags in `#334155`.

### Checkboxes & Radios
- Square 14px boxes with `0.125rem` radius. Background `#070D1A`, border `1px solid #334155`.
- Selected state: Solid `#22D3EE` background with an obsidian checkmark icon.

### Live Telemetry Pips (LED Status Indicators)
- 6px × 6px circular element with live pulsing ring animations (`animation: ping 2s cubic-bezier(0, 0, 0.2, 1) infinite`) mapped to real-time engine events.