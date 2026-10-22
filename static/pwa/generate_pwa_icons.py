# -*- coding: utf-8 -*-
"""生成管理后台的 PWA 图标。

本仓库不包含作者自用的品牌图标。默认生成中性占位图（纯色圆角方块 + 空心框），
保证 manifest 能正常加载；要换成你自己的图标：

    1. 把一张 512x512 或更大的正方形 PNG 命名为 icon_source.png 放到本目录
    2. python generate_pwa_icons.py
"""
import os
from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "icon_source.png")
TARGETS = [
    ("pwa-192.png", 192),
    ("pwa-512.png", 512),
    ("apple-touch-icon.png", 180),
]
BG = (43, 103, 230, 255)      # 与 manifest 的 theme_color 一致
FG = (255, 255, 255, 255)


def placeholder(size):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = size * 0.05
    d.rounded_rectangle([m, m, size - m, size - m],
                        radius=size * 0.22, fill=BG)
    q = size * 0.30
    lw = max(1, int(size * 0.055))
    d.rounded_rectangle([size / 2 - q / 2, size / 2 - q / 2,
                         size / 2 + q / 2, size / 2 + q / 2],
                        radius=size * 0.05, outline=FG, width=lw)
    return img


def load_source():
    if not os.path.isfile(SOURCE):
        return None
    im = Image.open(SOURCE).convert("RGBA")
    s = min(im.size)
    left, top = (im.width - s) // 2, (im.height - s) // 2
    return im.crop((left, top, left + s, top + s))


def main():
    src = load_source()
    if src is not None:
        print("使用 icon_source.png 生成图标")
        at = lambda n: src.resize((n, n), Image.LANCZOS)
    else:
        print("未找到 icon_source.png，生成中性占位图标")
        at = placeholder

    for name, size in TARGETS:
        p = os.path.join(HERE, name)
        at(size).save(p, "PNG")
        print("  " + name)

    if src is None:
        print("提示：要换成你自己的图标，把图片命名为 icon_source.png 放进本目录再跑一次")


if __name__ == "__main__":
    main()