# Draws the site's ambient light: two soft fields of seal gold and vermilion on the warm ground.
# Run: python tools/logo/ambient.py site/assets/ambient.webp
import sys
from PIL import Image, ImageDraw, ImageFilter
W, H = 480, 300  # small: the browser scales it up, and the blur hides the scaling
img = Image.new("RGB", (W, H), (22, 19, 15))
d = ImageDraw.Draw(img)
d.ellipse((260, -90, 560, 170), fill=(72, 52, 22))    # gold, top right, behind the stamp
d.ellipse((-140, 150, 170, 400), fill=(70, 26, 20))   # vermilion, lower left
d.ellipse((150, 90, 330, 230), fill=(40, 32, 22))     # brass haze, centre
img = img.filter(ImageFilter.GaussianBlur(56))
# Lossless, because lossy WebP shows its 16px blocks in a smooth field once scaled up.
img.save(sys.argv[1], "WEBP", lossless=True, method=6)
