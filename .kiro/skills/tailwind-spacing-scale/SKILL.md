---
name: tailwind-spacing-scale
description: >
  Use this skill whenever writing or editing frontend code with Tailwind CSS
  (JSX, TSX, HTML, Vue, Svelte, etc.) and you are about to write a
  spacing-related arbitrary value like min-h-[50px], w-[120px], gap-[10px],
  or similar. Also trigger when reviewing/refactoring existing className
  strings that contain bracket syntax for spacing properties. Ensures pixel
  values are expressed as Tailwind's numeric spacing scale instead of raw
  arbitrary values, taking advantage of Tailwind v4's dynamic spacing scale.
---

# Tailwind Spacing: Prefer Scale Values Over Arbitrary Brackets

## Rule

When a spacing-based utility needs a specific pixel value, **do not** reach
for arbitrary bracket syntax (`min-h-[50px]`) if the value can be expressed
as a multiple of the project's spacing unit. Prefer the scale form instead
(`min-h-12.5`).

```
❌ min-h-[50px]      ✅ min-h-12.5
❌ w-[120px]         ✅ w-30
❌ gap-[10px]        ✅ gap-2.5
❌ p-[6px]           ✅ p-1.5
❌ top-[100px]       ✅ top-25
```

## Why this works

Tailwind CSS v4 generates spacing-scale utilities **dynamically**. Every
spacing-based utility resolves to `calc(var(--spacing) * N)`, where
`--spacing` defaults to `0.25rem` (4px) and `N` can be **any number,
including decimals** — not just the fixed keys Tailwind v3 shipped with.
That means values like `p-13`, `gap-3.25`, or `min-h-12.5` work out of the
box with no theme config and no bracket syntax.

Arbitrary values (`[50px]`) still work, but they:
- opt out of the design system's consistent spacing rhythm
- don't get deduped/cached the same way as scale utilities
- are harder to scan and refactor (mixed px/rem, inconsistent units)
- signal "one-off exception" even when the value is perfectly on-grid

## How to convert px → scale value

```
multiplier = px_value / 4        (4px = the default --spacing unit)
```

| px    | multiplier (class suffix) | example        |
|-------|---------------------------|-----------------|
| 2px   | 0.5                        | `p-0.5`         |
| 4px   | 1                          | `p-1`           |
| 6px   | 1.5                        | `p-1.5`         |
| 10px  | 2.5                        | `gap-2.5`       |
| 12px  | 3                          | `mt-3`          |
| 13px  | 3.25                       | `px-3.25`       |
| 20px  | 5                          | `w-5`           |
| 25px  | 6.25                       | `h-6.25`        |
| 50px  | 12.5                       | `min-h-12.5`    |
| 100px | 25                         | `top-25`        |
| 120px | 30                         | `w-30`          |

If the division doesn't land on a clean or reasonable decimal (e.g. an odd
value like 17px → 4.25 is still fine and totally valid — Tailwind allows
any decimal), still prefer the scale form. Only fall back to arbitrary
bracket syntax when:

- the property isn't spacing-scale-based (colors, `grid-template-columns`,
  custom `box-shadow`, animation curves, arbitrary CSS variables, etc.)
- the value must exactly match an external constraint that isn't a multiple
  of the spacing unit in any useful way (rare — e.g. matching a third-party
  widget's exact pixel height)
- the project has explicitly changed `--spacing` and the conversion no
  longer maps to a clean multiplier worth writing by hand

## Applies to (spacing-scale utilities)

`p-*`, `px-*`, `py-*`, `pt/pr/pb/pl-*`, `m-*` (and directional variants),
`w-*`, `h-*`, `min-w-*`, `min-h-*`, `max-w-*`, `max-h-*`, `size-*`,
`gap-*`, `gap-x-*`, `gap-y-*`, `space-x-*`, `space-y-*`, `inset-*`,
`top/right/bottom/left-*`, `translate-x/y-*`, `scroll-m-*`, `scroll-p-*`.

## Does NOT apply to

Non-spacing arbitrary values are unaffected by this rule — arbitrary syntax
is still the correct tool for things like:

```
bg-[#1a2b3c]
grid-cols-[repeat(auto-fill,minmax(200px,1fr))]
shadow-[0_2px_10px_rgba(0,0,0,0.15)]
```

## Version note

This dynamic scale behavior is a **Tailwind v4** feature. If the project is
still on Tailwind v3, the spacing scale is a fixed set of keys and values
like `12.5` won't exist unless added to `theme.extend.spacing` in
`tailwind.config.js`. In that case, either extend the theme with the needed
key or fall back to the arbitrary bracket value — check the project's
`package.json` / config before assuming v4 behavior is available.

## Checklist before writing a spacing utility

1. Do I have a raw px value in mind? Convert it: `px / 4`.
2. Is the result a plain number or clean-ish decimal? Use it directly as
   the class suffix (`min-h-12.5`).
3. Confirm the project is on Tailwind v4 (check `package.json` /
   `tailwindcss` version, or look for `@import "tailwindcss"` in the CSS
   entry file instead of a `content`-driven v3 config).
4. Only use `[...]` bracket syntax if the property isn't spacing-based, or
   v4's dynamic scale genuinely isn't available.