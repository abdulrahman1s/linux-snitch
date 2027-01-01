#!/usr/bin/env python3
"""Makes the files next to it from Natural Earth, which is in the public domain.

    nix shell --impure --expr 'with import (builtins.getFlake "nixpkgs") {};
      python3.withPackages (p: [ p.numpy p.pillow p.pyshp p.scipy ])' \\
      --command python3 generate.py FOLDER

FOLDER has these, unpacked, from https://www.naturalearthdata.com/downloads/:
ne_50m_land, ne_50m_lakes, ne_50m_admin_0_countries, ne_50m_admin_0_boundary_lines_land,
ne_50m_geography_marine_polys, ne_10m_populated_places and NE2_50M_SR_W.

shapes.bin   coasts, lakes and borders
labels.tsv   countries, seas and cities, in English and Arabic
land/N-X-Y.jpg   what land looks like, in Web Mercator, in two sizes
sea.jpg      what the sea looks like
"""

import math
import pathlib
import sys

import numpy as np
import shapefile
from PIL import Image
from scipy import ndimage

HERE = pathlib.Path(__file__).parent
# The world is this wide and high in shapes.bin and labels.tsv.
WORLD = 1 << 20
TILE = 1024
Image.MAX_IMAGE_PIXELS = None


def project(longitude, latitude):
    latitude = max(-85.0511, min(85.0511, latitude))
    y = math.log(math.tan(math.pi / 4 + math.radians(latitude) / 2))
    return (longitude / 360 + 0.5) * WORLD, (0.5 - y / (2 * math.pi)) * WORLD


def number(value):
    """Small numbers, also negative ones, in few bytes."""
    value = value << 1 if value >= 0 else (-value << 1) - 1
    result = bytearray()
    while value >= 0x80:
        result.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes(result) + bytes([value])


def lines(shape):
    parts = [*shape.parts, len(shape.points)]
    for start, end in zip(parts, parts[1:]):
        yield shape.points[start:end]


def shapes(read):
    """For each layer the number of lines; for each line its flag, length and steps."""
    result = bytearray()
    for name in ["ne_50m_land", "ne_50m_lakes", "ne_50m_admin_0_boundary_lines_land"]:
        layer = []
        for item in read(name).iterShapeRecords():
            record = item.record.as_dict()
            if name == "ne_50m_lakes" and record["scalerank"] > 4:
                continue
            kind = record.get("FEATURECLA", "")
            unclear = "International" not in kind and name.endswith("lines_land")
            for line in lines(item.shape):
                points = []
                for point in line:
                    point = tuple(round(value) for value in project(*point))
                    if not points or points[-1] != point:
                        points.append(point)
                if len(points) > 1:
                    layer.append((unclear, points))
        result += number(len(layer))
        for unclear, points in layer:
            result += number(int(unclear)) + number(len(points))
            before = (0, 0)
            for x, y in points:
                result += number(x - before[0]) + number(y - before[1])
                before = (x, y)
        print(name, len(layer), sum(len(points) for _, points in layer))
    (HERE / "shapes.bin").write_bytes(result)


def labels(read):
    """Kind, x, y, the zoom from which to show it, English, Arabic."""
    rows = []

    def add(kind, longitude, latitude, zoom, english, arabic):
        x, y = (round(value) for value in project(longitude, latitude))
        english, arabic = (" ".join((text or "").split()) for text in (english, arabic))
        if english:
            rows.append((kind, x, y, f"{zoom:.1f}", english, arabic))

    for record in read("ne_50m_admin_0_countries").iterRecords():
        r = record.as_dict()
        add("country", r["LABEL_X"], r["LABEL_Y"], r["MIN_LABEL"], r["NAME_LONG"], r["NAME_AR"])
    for item in read("ne_50m_geography_marine_polys").iterShapeRecords():
        r = item.record.as_dict()
        # The middle of the biggest part, which is in the water for nearly all.
        part = max(lines(item.shape), key=area)
        x, y = inside(part)
        english = r["name"].title() if r["name"].isupper() else r["name"]
        add("sea", x, y, r["min_label"], english, r["name_ar"])
    for record in read("ne_10m_populated_places").iterRecords():
        r = {key.lower(): value for key, value in record.as_dict().items()}
        if r["min_zoom"] > 8:
            continue
        kind = "capital" if r["featurecla"] == "Admin-0 capital" else "city"
        add(kind, r["longitude"], r["latitude"], r["min_zoom"], r["name_en"] or r["name"], r["name_ar"])
    order = {"country": 0, "sea": 1, "capital": 2, "city": 3}
    rows.sort(key=lambda row: (order[row[0]], float(row[3]), row[4]))
    text = "".join("\t".join(map(str, row)) + "\n" for row in rows)
    (HERE / "labels.tsv").write_text(text)
    print("labels", len(rows), "without Arabic", sum(not row[5] for row in rows))


def area(points):
    pairs = zip(points, points[1:])
    return abs(sum(a[0] * b[1] - b[0] * a[1] for a, b in pairs)) / 2


def inside(points):
    """The point of a grid that is farthest from the edge."""
    points = np.array(points)
    low, high = points.min(0), points.max(0)
    size = 80
    mask = Image.new("1", (size, size))
    from PIL import ImageDraw

    scaled = (points - low) / np.maximum(high - low, 1e-9) * (size - 1)
    ImageDraw.Draw(mask).polygon([tuple(p) for p in scaled], fill=1)
    distance = ndimage.distance_transform_edt(np.pad(np.array(mask), 1))[1:-1, 1:-1]
    y, x = np.unravel_index(distance.argmax(), distance.shape)
    return low + np.array([x, y]) / (size - 1) * (high - low)


def mercator(image, size):
    """From a map on which each degree is as high as the others."""
    high, wide = image.shape[:2]
    y = (np.arange(size) + 0.5) / size
    latitude = np.degrees(np.arctan(np.sinh(math.pi * (1 - 2 * y))))
    rows = (90 - latitude) / 180 * high - 0.5
    columns = (np.arange(size) + 0.5) / size * wide - 0.5
    grid = np.meshgrid(rows, columns, indexing="ij")
    planes = [
        ndimage.map_coordinates(image[..., i], grid, order=1, mode="nearest", output=np.float32)
        for i in range(image.shape[2])
    ]
    return np.stack(planes, -1)


def relief(folder):
    source = np.array(Image.open(next(folder.rglob("NE2_50M_SR_W.tif"))).convert("RGB"))
    size = 8192
    image = mercator(source, size)
    del source
    red, green, blue = (image[..., i] for i in range(3))
    water = blue > red + 12
    # A little inland, so that the color of water does not reach into the land.
    water = ndimage.binary_dilation(water, iterations=2)
    nearest = ndimage.distance_transform_edt(
        water, return_distances=False, return_indices=True
    )
    image = image[nearest[0], nearest[1]]
    del nearest
    light = image.mean(-1)
    wide = ndimage.gaussian_filter(light, 24)
    # Light and shadow of mountains, without the color of the ground.
    shade = np.clip((light - wide) / 70, -0.6, 0.6)[..., None]
    # 0: dry and sandy, 1: green.
    lush = np.clip((image[..., 1] - image[..., 0]) / 22 + 0.35, 0, 1)
    lush = ndimage.gaussian_filter(lush, 5)[..., None]
    forest = np.clip((205 - wide) / 60, 0, 1)[..., None]
    snow = np.clip((wide - 232) / 14, 0, 1)[..., None]
    meadow = np.array([196, 232, 145]) * (1 - forest) + np.array([140, 205, 110]) * forest
    sand = np.array([243, 234, 200]) * (1 - forest) + np.array([222, 216, 160]) * forest
    land = meadow * lush + sand * (1 - lush)
    # Antarctica and the ice of Greenland, which has the colors of shallow water.
    y = (np.arange(size) + 0.5) / size
    south = np.degrees(np.arctan(np.sinh(math.pi * (1 - 2 * y)))) < -60
    pale = (image.max(-1) - image.min(-1) < 22) & (light > 212)
    pale = ndimage.gaussian_filter((pale | south[:, None]).astype(np.float32), 4)[..., None]
    snow = np.maximum(snow, np.clip(pale * 1.6 - 0.4, 0, 1))
    land = land * (1 - snow) + np.array([250, 252, 252]) * snow
    land = np.where(shade < 0, land * (1 + shade * 0.55), land + (255 - land) * shade * 0.7)
    land = Image.fromarray(np.clip(land, 0, 255).astype(np.uint8))

    tiles = HERE / "land"
    tiles.mkdir(exist_ok=True)
    for old in tiles.glob("*.jpg"):
        old.unlink()
    for level, across in enumerate([2, 8]):
        whole = land.resize((across * TILE,) * 2, Image.Resampling.LANCZOS)
        for x in range(across):
            for y in range(across):
                box = (x * TILE, y * TILE, (x + 1) * TILE, (y + 1) * TILE)
                name = tiles / f"{level}-{x}-{y}.jpg"
                whole.crop(box).save(name, quality=72, optimize=True, subsampling=2)

    # Light where it is shallow. How deep it is goes by the distance to land.
    dry = Image.fromarray(~water).convert("L").resize((1024, 1024), Image.Resampling.BOX)
    dry = np.array(dry, dtype=np.float32) / 255
    near = sum(
        ndimage.gaussian_filter(dry, sigma, mode=("nearest", "wrap")) * weight
        for sigma, weight in [(3, 0.4), (12, 0.6), (34, 0.8)]
    )
    near = np.clip(near * 1.7, 0, 1)[..., None]
    sea = np.array([45, 155, 240]) * (1 - near) + np.array([128, 208, 252]) * near
    Image.fromarray(sea.astype(np.uint8)).save(HERE / "sea.jpg", quality=88, subsampling=0)


def main():
    folder = pathlib.Path(sys.argv[1])

    def read(name):
        return shapefile.Reader(str(next(folder.rglob(name + ".shp"))), encoding="utf-8")

    shapes(read)
    labels(read)
    relief(folder)


main()
