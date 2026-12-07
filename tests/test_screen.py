from PIL import Image, ImageDraw

from uoassist.adapters.screen import Bar, ScreenReader, load_bars


def bar_image(fill_fraction: float) -> Image.Image:
    img = Image.new("RGB", (300, 300), (40, 40, 40))
    d = ImageDraw.Draw(img)
    if fill_fraction > 0:
        d.rectangle([100, 200, 100 + int(110 * fill_fraction) - 1, 203], fill=(24, 120, 210))
    return img


def test_bar_fraction():
    bar = Bar("hits", (100, 200, 210, 204), (24, 120, 210))
    for f in (0.0, 0.25, 0.5, 1.0):
        assert abs(bar.read(bar_image(f)) - f) < 0.02


def test_reader_with_config(tmp_path):
    cfg = tmp_path / "bars.toml"
    cfg.write_text('[bars.hits]\nbox = [100, 200, 210, 204]\ncolor = [24, 120, 210]\n')
    r = ScreenReader(load_bars(cfg), grab=lambda: bar_image(0.6))
    assert abs(r.read_once()["hits"] - 0.6) < 0.02
