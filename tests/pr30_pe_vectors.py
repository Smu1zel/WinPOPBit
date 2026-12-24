# Independent test vectors retained from the earlier PE corrections.

import struct


def make_pe(is64=True, directories=16):
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    optional_size = (112 if is64 else 96) + directories * 8
    struct.pack_into(
        "<HHIIIHH",
        data,
        0x84,
        0x8664 if is64 else 0x14C,
        1,
        0,
        0,
        0,
        optional_size,
        0x22 if is64 else 0x102,
    )
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B if is64 else 0x10B)
    struct.pack_into("<I", data, opt + 4, 0x200)
    struct.pack_into("<II", data, opt + 16, 0x1000, 0x1000)
    if is64:
        struct.pack_into("<Q", data, opt + 24, 0x140000000)
    else:
        struct.pack_into("<II", data, opt + 24, 0x1000, 0x400000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", data, opt + 68, 3)
    struct.pack_into("<I", data, opt + (108 if is64 else 92), directories)
    section = opt + optional_size
    data[section : section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    data[0x200:] = b"\x90" * 0x200
    return bytes(data)


def changed(offset, fmt, value):
    data = bytearray(make_pe())
    struct.pack_into(fmt, data, offset, value)
    return bytes(data)


INVALID = {
    "empty": b"",
    "plain_data": b"this is not a PE image",
    "short_dos": b"MZ" + b"\0" * 30,
    "missing_pe_offset": b"MZ" + b"\0" * 62,
    "pe_offset_outside_file": changed(0x3C, "<I", 0x10000),
    "bad_pe_signature": changed(0x80, "<I", 0x5850),
    "truncated_coff": make_pe()[:0x90],
    "truncated_optional": make_pe()[:0x100],
    "missing_optional": changed(0x94, "<H", 0),
    "short_fixed_optional": changed(0x94, "<H", 0x60),
    "unsupported_optional_magic": changed(0x98, "<H", 0x9999),
    "truncated_section_table": make_pe()[:0x1A0],
    "section_count_exceeds_file": changed(0x86, "<H", 20),
    "headers_exceed_file": changed(0xD4, "<I", 0x800),
    "headers_do_not_cover_table": changed(0xD4, "<I", 0x100),
    "truncated_raw_section": make_pe()[:-1],
    "raw_section_pointer_outside": changed(0x19C, "<I", 0x800),
    "directory_table_exceeds_optional": changed(0x104, "<I", 17),
}


def valid_variants():
    bss = bytearray(make_pe())
    struct.pack_into("<I", bss, 0x188 + 8, 0x1800)
    struct.pack_into("<II", bss, 0x188 + 16, 0, 0)
    struct.pack_into("<I", bss, 0x188 + 36, 0xC0000080)
    struct.pack_into("<I", bss, 0x98 + 56, 0x3000)
    virtual = bytearray(make_pe())
    struct.pack_into("<I", virtual, 0x188 + 8, 0x1800)
    struct.pack_into("<I", virtual, 0x98 + 56, 0x3000)
    return {
        "pe32_plus": make_pe(),
        "pe32": make_pe(False),
        "bss_without_raw_data": bytes(bss),
        "overlay": make_pe() + b"opaque trailing data",
        "virtual_larger_than_raw": bytes(virtual),
        "raw_larger_than_virtual": changed(0x190, "<I", 0x80),
        "zero_directories_pe32": make_pe(False, 0),
        "zero_directories_pe32_plus": make_pe(True, 0),
    }


HEADER_SIZE = 0x400

BAD_RANGES = {
    "inside_headers": ((0x200, 0x200),),
    "crosses_header_end": ((0x200, 0x400),),
    "starts_at_zero": ((0, 0x200),),
    "one_byte_inside_headers": ((0x3FF, 1),),
    "identical": ((0x400, 0x200), (0x400, 0x200)),
    "partial": ((0x400, 0x400), (0x600, 0x400)),
    "contained": ((0x400, 0x600), (0x600, 0x200)),
    "same_start": ((0x400, 0x200), (0x400, 0x400)),
    "reversed_raw_order": ((0x600, 0x400), (0x400, 0x400)),
    "non_neighbor_headers": ((0x400, 0x400), (0xC00, 0x200), (0x600, 0x200)),
    "one_byte_intersection": ((0x400, 0x201), (0x600, 0x200)),
}


def section_image(ranges, is64=True, *, virtual_sizes=None, overlay=b""):
    """Create headers and raw extents independently of the validator's logic."""
    data = bytearray(make_pe(is64))
    length = max([0x1000] + [start + size for start, size in ranges if size])
    data.extend(b"\xcc" * (length - len(data)))
    table = 0x98 + struct.unpack_from("<H", data, 0x94)[0]
    struct.pack_into("<H", data, 0x86, len(ranges))
    struct.pack_into("<II", data, 0x98 + 56, (len(ranges) + 2) * 0x1000, HEADER_SIZE)
    data[table : table + 40 * len(ranges)] = b"\0" * (40 * len(ranges))
    for index, (start, size) in enumerate(ranges):
        section = table + 40 * index
        data[section : section + 8] = (".s" + str(index)).encode().ljust(8, b"\0")
        virtual_size = (
            virtual_sizes[index] if virtual_sizes is not None else (size or 0x200)
        )
        struct.pack_into(
            "<IIII", data, section + 8, virtual_size, (index + 1) * 0x1000, size, start
        )
        struct.pack_into("<I", data, section + 36, 0x60000020)
    return bytes(data) + overlay


def valid_images(is64):
    return {
        "adjacent": section_image(((0x400, 0x200), (0x600, 0x200)), is64),
        "gapped": section_image(((0x400, 0x200), (0x800, 0x200)), is64),
        "reversed_raw_order": section_image(((0x800, 0x200), (0x400, 0x200)), is64),
        "bss_zero_pointer": section_image(((0x400, 0x200), (0, 0)), is64),
        "bss_pointer_inside_other_data": section_image(
            ((0x400, 0x200), (0x500, 0)), is64
        ),
        "bss_pointer_past_eof": section_image(((0x400, 0x200), (0x1200, 0)), is64),
        "overlay": section_image(((0x400, 0x200),), is64, overlay=b"opaque overlay"),
        "virtual_larger_than_raw": section_image(
            ((0x400, 0x200),), is64, virtual_sizes=(0x1800,)
        ),
        "raw_larger_than_virtual": section_image(
            ((0x400, 0x200),), is64, virtual_sizes=(0x80,)
        ),
        "last_byte_at_eof": section_image(((0xC00, 0x400),), is64),
        "starts_exactly_after_headers": section_image(((0x400, 1),), is64),
    }


def machine_pe(machine, is64=True):
    data = bytearray(make_pe(is64))
    struct.pack_into("<H", data, 0x84, machine)
    return bytes(data)


VARIANTS = {
    "x86": make_pe(False),
    "x64": make_pe(),
    "armnt": machine_pe(0x1C4, False),
    "arm64": machine_pe(0xAA64),
    "arm64ec": machine_pe(0xA641),
    "arm64x": machine_pe(0xA64E),
    "ia64": machine_pe(0x200),
    "unknown_zero": machine_pe(0),
    "unknown_ffff": machine_pe(0xFFFF),
    "amd64_with_pe32": machine_pe(0x8664, False),
    "i386_with_pe32_plus": machine_pe(0x14C),
}
