#!/bin/sh
# Encode recorded frames into the README/website assets.
#   sh demo/encode.sh FRAMES_DIR OUT_DIR [FPS]
set -eu
IN=$1; OUT=$2; FPS=${3:-15}
mkdir -p "$OUT"
ffmpeg -y -loglevel error -framerate "$FPS" -i "$IN/f%05d.jpg" -c:v libx264 -preset veryfast -crf 23 -pix_fmt yuv420p -movflags +faststart "$OUT/demo.mp4"
# GIF: 960px wide, 12 fps, palette per clip; stays well under 10 MB for a 25 s clip
ffmpeg -y -loglevel error -i "$OUT/demo.mp4" -vf "fps=12,scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" "$OUT/demo.gif"
ls -lh "$OUT/demo.mp4" "$OUT/demo.gif"
