---
name: zoomable-image
description: Use whenever you add or change a full-size image display in the AI Treasurer frontend (receipt preview, upload preview, cash in proof, any viewer or modal that shows an image). Every such image must support scroll-to-zoom and click-drag pan by using the shared ZoomableImage component, never a plain img.
---

# Zoom and pan on every image display

Every place that shows an image at full size (not a grid thumbnail) uses `frontend/src/components/ZoomableImage.jsx`. Do not write a new `<img>` for these, and do not copy the zoom/pan code again.

## Behavior (already built in)

- Mouse wheel zooms toward the cursor, clamped 1x to 5x. At 1x the image is centred, so zooming back out resets the pan.
- **Zoom in / zoom out buttons** sit at the top centre of every image (for touchpad and touch users). They zoom 1.5x per click toward the centre, with the same 1x to 5x limits, and are disabled at the limits. They come with the component, so no extra markup is needed; `children` overlays must avoid the top centre.
- Click and drag pans while zoomed (grab / grabbing cursor, pointer capture, `touch-none`).
- A small `2.4×` badge shows at the bottom left while zoomed.
- The wheel listener is native and non-passive, so the page or modal behind does not scroll while zooming over the image.

## Usage

```jsx
import ZoomableImage from './ZoomableImage'

<ZoomableImage
  key={imageUrl}                 // changing the key resets zoom/pan for a new image
  src={imageUrl}                 // falsy src renders no <img> (fallback/children still render)
  alt="Proof of cash in"
  className="h-64 w-full rounded-[7px] border border-line bg-paper"   // the box MUST have a height
  imgClassName="transition-opacity"        // optional, extra classes for the <img>
  fallback={<Icon name="receipt" size={48} />}   // optional, drawn behind the image (placeholder/spinner)
  onLoad={...} onError={...} decoding="async"    // any other props go to the <img>
>
  {/* optional overlays drawn on top of the image, e.g. prev/next buttons */}
</ZoomableImage>
```

Rules:

1. Give the box an explicit height (`h-64`, `h-[72vh]`, `min-h-[40vh]`, `flex-1` inside a sized parent). The image is `absolute inset-0 object-contain`, so a box with no height collapses to nothing.
2. Pass `key` tied to the image (url, or the record id) so zoom resets when it changes.
3. Overlays that must stay clickable (prev/next) go in `children`; they sit above the image and are not zoomed.
4. Thumbnails in grids/tables stay plain `<img loading="lazy">`. Only full-size views zoom. A thumbnail that opens a viewer opens it on the same page (an in-page overlay), never `target="_blank"`.
5. Blob/object URLs are revoked by the caller, as `AddReceiptModal` and `AddCashInModal` do.

## Where it is used now

- `pages/Folders.jsx` `ReceiptPreview` (with prev/next overlays, spinner fallback)
- `components/AddReceiptModal.jsx` (upload preview, PDFs rasterized to an image first)
- `components/AddCashInModal.jsx` (proof preview)
- `components/CashInSection.jsx` (in-page proof viewer)

When you add a new image view, add it to this list.
