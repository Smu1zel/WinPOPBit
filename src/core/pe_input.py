"""On-disk PE structure and optional patcher architecture checks before any patching begins."""

import pefile

# Match Machine and optional-header Magic together: PE32+ alone is not x64.
_ARCHITECTURES = {"x86": (0x14C, 0x10B), "x64": (0x8664, 0x20B)}
_PATCHER_ARCHITECTURES = {
    "kernel_cx16": ("x64",),
    "kernel_sse42": ("x64",),
    "winload": ("x64",),
    "kernel_nx": ("x86",),
    "hal_nx": ("x86",),
    "winload_nx": ("x86",),
    "provtool_exit": ("x86", "x64"),
}


def validate_pe_input(data, input_path, *, patcher=None):
    """Check headers and declared raw ranges without changing input bytes.

    If patcher is supplied, also require its supported Machine/Magic pair.
    Omitting it preserves the structural-only API. Unknown patchers are errors.
    Nonempty raw-data ranges must not overlap headers or each other;
    adjacent ranges and zero-sized sections remain allowed.
    This is not signature verification, target-build identification or full
    Windows-loader validation. Parser warnings are not treated as fatal.
    """
    if patcher is not None and patcher not in _PATCHER_ARCHITECTURES:
        raise ValueError(f"Unknown PE architecture policy: {patcher!r}")
    try:
        with pefile.PE(data=bytes(data), fast_load=True) as image:
            optional_start = image.DOS_HEADER.e_lfanew + 24
            optional_size = image.FILE_HEADER.SizeOfOptionalHeader
            optional_end = optional_start + optional_size
            if optional_end > len(data):
                raise pefile.PEFormatError("Truncated optional header")
            minimum = {0x10B: 96, 0x20B: 112}.get(image.OPTIONAL_HEADER.Magic)
            if minimum is None:
                raise pefile.PEFormatError("Expected a PE32 or PE32+ optional header")
            if optional_size < minimum:
                raise pefile.PEFormatError(
                    "Optional header is smaller than its fixed fields"
                )
            if image.OPTIONAL_HEADER.NumberOfRvaAndSizes * 8 > optional_size - minimum:
                raise pefile.PEFormatError(
                    "Data-directory table exceeds the optional header"
                )
            section_count = image.FILE_HEADER.NumberOfSections
            section_table_end = optional_end + section_count * 40
            if section_table_end > len(data) or len(image.sections) != section_count:
                raise pefile.PEFormatError("Truncated section table")
            headers_size = image.OPTIONAL_HEADER.SizeOfHeaders
            if headers_size < section_table_end or headers_size > len(data):
                raise pefile.PEFormatError(
                    "Header size does not cover the headers within the file"
                )
            raw_ranges = []
            for section in image.sections:
                if not section.SizeOfRawData:
                    continue
                start = section.PointerToRawData
                end = start + section.SizeOfRawData
                if end > len(data):
                    raise pefile.PEFormatError(
                        "Section raw data extends beyond the file"
                    )
                if start < headers_size:
                    raise pefile.PEFormatError("Section raw data overlaps PE headers")
                raw_ranges.append((start, end))
            raw_ranges.sort()
            for previous, current in zip(raw_ranges, raw_ranges[1:]):
                if current[0] < previous[1]:
                    raise pefile.PEFormatError("Section raw-data ranges overlap")
            if patcher is not None:
                expected = _PATCHER_ARCHITECTURES[patcher]
                pair = (image.FILE_HEADER.Machine, image.OPTIONAL_HEADER.Magic)
                if pair not in tuple(_ARCHITECTURES[name] for name in expected):
                    raise pefile.PEFormatError(
                        f"Incompatible PE architecture for {patcher}: "
                        f"Machine=0x{pair[0]:04X}, Magic=0x{pair[1]:04X}; "
                        f"expected {' or '.join(expected)}"
                    )
    except pefile.PEFormatError as error:
        print(f"[-] Invalid PE input '{input_path}': {error}")
        return False
    return True
