---
name: CHRONO-VAULT V3.0
colors:
  surface: '#00132f'
  surface-dim: '#00132f'
  surface-bright: '#273958'
  surface-container-lowest: '#000e25'
  surface-container-low: '#061b38'
  surface-container: '#0b1f3d'
  surface-container-high: '#172a48'
  surface-container-highest: '#233553'
  on-surface: '#d6e3ff'
  on-surface-variant: '#bbc9cf'
  inverse-surface: '#d6e3ff'
  inverse-on-surface: '#1e304f'
  outline: '#859398'
  outline-variant: '#3c494e'
  surface-tint: '#3cd7ff'
  primary: '#a8e8ff'
  on-primary: '#003642'
  primary-container: '#00d4ff'
  on-primary-container: '#00586b'
  inverse-primary: '#00677e'
  secondary: '#e0b6ff'
  on-secondary: '#4c007d'
  secondary-container: '#6d11ad'
  on-secondary-container: '#d7a4ff'
  tertiary: '#00ff88'
  on-tertiary: '#003919'
  tertiary-container: '#00df76'
  on-tertiary-container: '#005d2d'
  error: '#ffb4ab'
  on-error: '#690005'
  error-container: '#93000a'
  on-error-container: '#ffdad6'
  primary-fixed: '#b4ebff'
  primary-fixed-dim: '#3cd7ff'
  on-primary-fixed: '#001f27'
  on-primary-fixed-variant: '#004e5f'
  secondary-fixed: '#f2daff'
  secondary-fixed-dim: '#e0b6ff'
  on-secondary-fixed: '#2e004e'
  on-secondary-fixed-variant: '#6a0baa'
  tertiary-fixed: '#60ff99'
  tertiary-fixed-dim: '#00e479'
  on-tertiary-fixed: '#00210c'
  on-tertiary-fixed-variant: '#005228'
  background: '#00132f'
  on-background: '#d6e3ff'
  surface-variant: '#233553'
typography:
  display-logo:
    fontFamily: Space Grotesk
    fontSize: 24px
    fontWeight: '700'
    lineHeight: 120%
    letterSpacing: 0.1em
  h1-technical:
    fontFamily: Space Grotesk
    fontSize: 32px
    fontWeight: '600'
    lineHeight: 110%
    letterSpacing: -0.02em
  h2-technical:
    fontFamily: Space Grotesk
    fontSize: 24px
    fontWeight: '500'
    lineHeight: 120%
  body-main:
    fontFamily: Inter
    fontSize: 14px
    fontWeight: '400'
    lineHeight: 160%
  body-bold:
    fontFamily: Inter
    fontSize: 14px
    fontWeight: '600'
    lineHeight: 160%
  terminal-code:
    fontFamily: JetBrains Mono
    fontSize: 13px
    fontWeight: '400'
    lineHeight: 150%
  label-caps:
    fontFamily: JetBrains Mono
    fontSize: 11px
    fontWeight: '700'
    lineHeight: 100%
    letterSpacing: 0.08em
  status-label:
    fontFamily: Inter
    fontSize: 12px
    fontWeight: '500'
    lineHeight: 100%
spacing:
  unit: 4px
  xs: 4px
  sm: 8px
  md: 16px
  lg: 24px
  xl: 48px
  gutter: 20px
  container-padding: 32px
---

## Brand & Style

The design system is engineered to evoke a sense of high-stakes precision, absolute control, and advanced technological superiority. It targets elite security analysts and adversarial testers who require a high-density, mission-critical environment.

The visual style is **Cyber-Tactical**, blending elements of **Glassmorphism** with a **Retro-Futurist / Terminal** influence. It utilizes deep layering, microscopic detail, and luminous feedback loops to signify system vitality. Key characteristics include:
- **Kinetic Feedback:** Every interaction is met with an immediate luminous response.
- **Atmospheric Depth:** Use of noise textures and scanline overlays to create a "glass-cockpit" feel.
- **Aggressive Precision:** Sharp lines paired with mathematical layouts to reinforce the technical nature of security operations.

## Colors

This design system utilizes a high-contrast dark palette optimized for long-duration surveillance and low-light operations. 

- **Foundation:** The deep navy-black hues (#010714 to #111d35) provide a structured depth that minimizes eye strain while allowing accents to pop.
- **Accents:** Cyan serves as the primary action color. Success and blocked events are denoted in Terminal Green, while critical breaches utilize a high-intensity Penetrated Red.
- **PQC Layer:** A Post-Quantum Cryptography (PQC) layer is identified by a deep purple to distinguish next-gen security protocols from standard traffic.

## Typography

The typography strategy employs three distinct typefaces to separate hierarchy and function:
1. **Space Grotesk (Logo & Headlines):** Used for structural branding and primary section headings to provide a futuristic, geometric edge.
2. **Inter (UI & Body):** The workhorse for all standard interface elements, offering maximum readability at small scales.
3. **JetBrains Mono (Data & Terminal):** Used for code blocks, logs, and technical metadata. It reinforces the "under-the-hood" aesthetic of a security tool.

## Layout & Spacing

The design system follows a **12-column Fluid Grid** layout constrained by a minimum width of 1200px. 

- **Density:** High density is preferred. Information is grouped into modules that utilize a 4px base unit. 
- **Layout Model:** A fixed sidebar (collapsed or expanded) paired with a flexible dashboard area.
- **Rhythm:** Gutters are strictly 20px to allow for prominent "glow" margins between cards without overlapping light effects.

## Elevation & Depth

Depth is achieved through **Tonal Layering** and **Atmospheric Effects** rather than traditional shadows.

- **The Stack:** Level 0 is the base `#010714`. Level 1 (Cards) sits at `#0d1526`. Level 2 (Modals/Popovers) sits at `#111d35`.
- **Inner Glow:** Interactive elements feature an `inner-shadow` glow (0.5 opacity Cyan) upon hover to simulate a physical back-lit panel.
- **Scanlines:** A global overlay of 1px scanlines (2px spacing) at 3% opacity is applied to the entire viewport to unify the digital "screen" aesthetic.
- **Noise:** A subtle grain texture is applied to card backgrounds to prevent flat color banding and add a tactile "hardware" feel.

## Shapes

The design system adopts a **Sharp (0px)** roundedness philosophy. 

- **Hard Edges:** All buttons, cards, and input fields utilize 90-degree corners to reflect military-grade hardware interfaces.
- **Angled Accents:** Where visual interest is needed, 45-degree "clipped corners" (dog-ear style) are used for status badges or active tabs.
- **Borders:** Borders are thin (1px). Active cards utilize an animated linear-gradient border stroke to indicate ongoing processes or live attacks.

## Components

- **Buttons:** Sharp corners, 1px solid border. Default state is ghost; hover state fills with the accent color and adds a 10px outer blur glow.
- **Status Chips:** Small, rectangular badges with monospace text. Uses a "pulse" animation (low-opacity ring expanding outward) for critical alerts.
- **Terminal Inputs:** Single-line fields with a `>` prefix. Text is #00ff88 (Terminal Green) with a blinking block cursor.
- **Cards:** The primary container. Features a subtle `#111d35` top-edge highlight and the grain texture. Active attack cards feature a moving gradient border (Cyan to Red).
- **Data Tables:** Zebra-striping using `#0a0f1e`. Header row is sticky with a `backdrop-filter: blur(8px)` to maintain visibility over scrolling content.
- **Gauges:** Circular or linear progress indicators using segmented blocks (DPI-style) rather than smooth fills to emphasize the digital/technical nature.