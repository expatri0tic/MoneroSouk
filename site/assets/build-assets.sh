#!/bin/sh
# Generates MoneroSouk site raster assets from scratch with ImageMagick.
# Run from repository root: sh site/assets/build-assets.sh
set -eu

OUT="site/assets"
FONT_B="/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
BG="#181A1F"
SURF="#22262E"
BORDER="#30363D"
TEXT="#E2E6EC"
MUTED="#9BA3B0"
ACCENT="#F26822"

mkdir -p "$OUT"

# --- emblem.png (512) + favicon.png (32) + emblem-192.png (192)
magick -size 512x512 xc:none \
  -fill "$SURF" -draw "roundrectangle 8,8 504,504 96,96" \
  -stroke "$BORDER" -strokewidth 6 -fill none -draw "roundrectangle 8,8 504,504 96,96" \
  -stroke "$TEXT" -strokewidth 16 -fill none -draw "circle 256,256 256,52" \
  -stroke "$ACCENT" -strokewidth 26 -fill none -draw "arc 96,96 416,416 215,335" \
  -stroke "$TEXT" -strokewidth 14 -draw "line 160,238 352,238" \
  -draw "line 256,238 256,392" \
  -stroke "$ACCENT" -strokewidth 12 -draw "line 256,120 256,196" \
  -stroke "$TEXT" -strokewidth 10 -fill none -draw "arc 118,238 208,320 20,160" \
  -draw "arc 304,238 394,320 20,160" \
  "$OUT/emblem.png"
magick "$OUT/emblem.png" -resize 32x32 "$OUT/favicon.png"
magick "$OUT/emblem.png" -resize 192x192 "$OUT/emblem-192.png"

# --- hero-banner.jpg (1920x1080, text-free)
magick -size 1200x1200 radial-gradient:"$ACCENT"-"#F2682200" "$OUT/.glow.png"
magick -size 1920x1080 xc:"$BG" \
  \( -size 1920x1080 gradient:'#10121600-#101216FF' \) -compose over -composite \
  "$OUT/.glow.png" -geometry +860+120 -compose screen -composite \
  -stroke "${BORDER}80" -strokewidth 2 -fill none \
  -draw "line 0,860 1920,540" -draw "line 0,980 1920,660" -draw "line 0,1100 1920,780" \
  -stroke "${ACCENT}66" -strokewidth 3 \
  -draw "arc 900,80 2300,1480 200,320" \
  -draw "arc 1040,220 2440,1620 200,320" \
  -stroke "${TEXT}22" -strokewidth 2 \
  -draw "arc 760,300 2160,1700 30,150" \
  -quality 88 "$OUT/hero-banner.jpg"

# --- og-card.jpg (1200x630, wordmark + tagline)
magick -size 1000x1000 radial-gradient:"$ACCENT"-"#F2682200" "$OUT/.glow2.png"
magick -size 1200x630 xc:"$BG" \
  "$OUT/.glow2.png" -geometry +640+40 -compose screen -composite \
  -stroke "${BORDER}" -strokewidth 2 -fill none -draw "line 0,592 1200,568" \
  -stroke "${ACCENT}" -strokewidth 4 -draw "line 72,116 72,470" \
  -font "$FONT_B" -fill "$TEXT" -pointsize 92 -annotate +112+292 "Monero" \
  -fill "$ACCENT" -pointsize 92 -annotate +492+292 "Souk" \
  -fill "$MUTED" -font "$FONT_B" -pointsize 30 -annotate +116+356 "Non-custodial fiat <-> XMR swaps in your browser" \
  -fill "$ACCENT" -pointsize 24 -annotate +116+424 "2-of-3 FROST | 0% PROTOCOL FEE | NOSTR | WASM" \
  -quality 90 "$OUT/og-card.jpg"

# --- lockup.png (1024x1024, 1:1 wordmark + emblem)
magick -font "$FONT_B" -pointsize 128 -background none -fill "$TEXT" label:"Monero" "$OUT/.w1.png"
magick -font "$FONT_B" -pointsize 128 -background none -fill "$ACCENT" label:"Souk" "$OUT/.w2.png"
magick "$OUT/.w1.png" "$OUT/.w2.png" +append "$OUT/.word.png"
WORD_W=$(identify -format '%w' "$OUT/.word.png")
WORD_X=$(( (1024 - WORD_W) / 2 ))
magick -font "$FONT_B" -pointsize 32 -background none -fill "$MUTED" label:"0% FEE · NON-CUSTODIAL · P2P" "$OUT/.tag.png"
TAG_W=$(identify -format '%w' "$OUT/.tag.png")
TAG_X=$(( (1024 - TAG_W) / 2 ))
magick -size 1024x1024 xc:"$BG" \
  -stroke "$BORDER" -strokewidth 3 -fill none -draw "roundrectangle 32,32 992,992 48,48" \
  "$OUT/emblem.png" -geometry 288x288+368+150 -compose over -composite \
  "$OUT/.word.png" -geometry "+${WORD_X}+520" -compose over -composite \
  "$OUT/.tag.png" -geometry "+${TAG_X}+840" -compose over -composite \
  "$OUT/lockup.png"
rm -f "$OUT/.w1.png" "$OUT/.w2.png" "$OUT/.word.png" "$OUT/.tag.png"

rm -f "$OUT/.glow.png" "$OUT/.glow2.png"
echo "built: $(ls -1 $OUT | tr '\n' ' ')"
