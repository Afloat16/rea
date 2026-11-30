"""Record PyPNG PNG encodings and independently verify them with Pillow.

Requires pypng==0.20220715.0 and Pillow==13.0.0. Normal tests consume only
vectors.json. Run this script, then apply the repository JSON formatter.
Packing, transparency and filtering follow https://www.w3.org/TR/png-3/.
"""

import base64
import hashlib
import io
import json
from pathlib import Path
import struct
import zlib

import png
from PIL import Image, __version__ as pillow_version

WIDTH, HEIGHT = 9, 6
FILTERS = [4, 1, 2, 3, 4, 0]


def chunk(kind, payload):
    typed = kind + payload
    return (struct.pack(">I", len(payload)) + typed
            + struct.pack(">I", zlib.crc32(typed)))


def filtered(encoded, bytes_per_pixel):
    """Refilter producer-owned bytes, including nonzero unused row-tail bits."""
    offset, chunks, compressed = 8, [], []
    while offset < len(encoded):
        size = struct.unpack_from(">I", encoded, offset)[0]
        kind, data = encoded[offset + 4:offset + 8], encoded[offset + 8:offset + 8 + size]
        if kind == b"IDAT":
            compressed.append(data)
        else:
            chunks.append((kind, data))
        offset += size + 12
    raw = zlib.decompress(b"".join(compressed))
    stride = len(raw) // HEIGHT - 1
    rows = []
    for y in range(HEIGHT):
        assert raw[y * (stride + 1)] == 0  # PyPNG's unfiltered producer output
        row = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        bit_depth = chunks[0][1][8]
        if bit_depth < 8:
            unused = (8 - WIDTH * bit_depth % 8) % 8
            row[-1] |= (1 << unused) - 1
        rows.append(row)
    output = bytearray()
    for y, kind in enumerate(FILTERS):
        output.append(kind)
        for x, value in enumerate(rows[y]):
            a = rows[y][x - bytes_per_pixel] if x >= bytes_per_pixel else 0
            b = rows[y - 1][x] if y else 0
            c = rows[y - 1][x - bytes_per_pixel] if y and x >= bytes_per_pixel else 0
            prediction = a + b - c
            distances = [abs(prediction - item) for item in (a, b, c)]
            paeth = (a, b, c)[distances.index(min(distances))]
            output.append((value - (0, a, b, (a + b) // 2, paeth)[kind]) % 256)
    return (encoded[:8] + b"".join(chunk(kind, data) for kind, data in chunks[:-1])
            + chunk(b"IDAT", zlib.compress(output)) + chunk(b"IEND", b""))


def record(name, rows, rgba, options, channels):
    output = io.BytesIO()
    png.Writer(WIDTH, HEIGHT, **options).write(output, rows)
    encoded = output.getvalue()
    refiltered = filtered(encoded, channels)
    for image_bytes in (encoded, refiltered):
        image = Image.open(io.BytesIO(image_bytes)).convert("RGBA")
        assert image.size == (WIDTH, HEIGHT)
        assert image.tobytes() == rgba, name
    reference = io.BytesIO()
    Image.frombytes("RGBA", (WIDTH, HEIGHT), rgba).save(reference, format="PNG")
    changed = bytearray(rgba)
    changed[-1] ^= 0x20  # One alpha channel changes, even for transparent pixels.
    changed_image = io.BytesIO()
    Image.frombytes("RGBA", (WIDTH, HEIGHT), bytes(changed)).save(changed_image, format="PNG")
    return {
        "name": name,
        "bit_depth": encoded[24],
        "color_type": encoded[25],
        "decoded_rgba_sha256": hashlib.sha256(rgba).hexdigest(),
        "reference": base64.b64encode(reference.getvalue()).decode("ascii"),
        "producer": base64.b64encode(encoded).decode("ascii"),
        "filtered": base64.b64encode(refiltered).decode("ascii"),
        "changed": base64.b64encode(changed_image.getvalue()).decode("ascii"),
    }


assert pillow_version == "13.0.0"
assert png.__version__ == "0.20220715.0"
vectors = []
for depth in (1, 2, 4, 8):
    maximum = (1 << depth) - 1
    samples = [(x + 3 * y) % (maximum + 1) for y in range(HEIGHT) for x in range(WIDTH)]
    rows = [samples[y * WIDTH:(y + 1) * WIDTH] for y in range(HEIGHT)]
    transparent = {"transparent": 1} if depth == 8 else {}
    rgba = bytes(channel for value in samples
                 for channel in (value * 255 // maximum,) * 3
                 + (0 if depth == 8 and value == 1 else 255,))
    vectors.append(record(f"gray-{depth}", rows, rgba,
                          {"greyscale": True, "bitdepth": depth, **transparent}, 1))

samples = [(x * 31 + y * 19) % 256 for y in range(HEIGHT) for x in range(WIDTH)]
alphas = [(x * 17 + y * 43) % 256 for y in range(HEIGHT) for x in range(WIDTH)]
rows = [[channel for pair in zip(samples[y * WIDTH:(y + 1) * WIDTH],
                                alphas[y * WIDTH:(y + 1) * WIDTH]) for channel in pair]
        for y in range(HEIGHT)]
rgba = bytes(channel for value, alpha in zip(samples, alphas)
             for channel in (value, value, value, alpha))
vectors.append(record("gray-alpha-8", rows, rgba,
                      {"greyscale": True, "alpha": True, "bitdepth": 8}, 2))

for depth in (1, 2, 4, 8):
    count = min(1 << depth, 23)
    # A short tRNS table leaves the remaining palette entries fully opaque.
    palette = [(11, 22, 33, 0)] + [(i * 9, i * 7, 255 - i * 5) for i in range(1, count)]
    if count > 2:
        palette[1] = (50, 60, 70, 123)
    samples = [(x + 3 * y) % count for y in range(HEIGHT) for x in range(WIDTH)]
    rows = [samples[y * WIDTH:(y + 1) * WIDTH] for y in range(HEIGHT)]
    rgba = bytes(channel for index in samples
                 for channel in (palette[index] if len(palette[index]) == 4 else palette[index] + (255,)))
    vectors.append(record(f"indexed-{depth}", rows, rgba,
                          {"palette": palette, "bitdepth": depth}, 1))

Path(__file__).with_name("vectors.json").write_text(json.dumps({
    "producer": "PyPNG " + png.__version__,
    "oracle": "Pillow " + pillow_version,
    "width": WIDTH, "height": HEIGHT,
    "filters": FILTERS, "vectors": vectors,
}, indent=2) + "\n")
print(f"PyPNG {png.__version__}; Pillow {pillow_version}: {len(vectors)} formats, "
      f"{len(vectors) * 2} independently decoded PNGs, {WIDTH * HEIGHT} pixels each")
