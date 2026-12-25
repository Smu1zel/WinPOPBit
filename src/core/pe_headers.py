"""Grow a PE section table without changing any section RVA or permissions."""

import struct


def ensure_section_header_room(image, additional=1):
    """Reserve header entries, preserving all standard on-disk file pointers.

    Grow only into unused header RVA space before the first mapped section.
    File-backed bytes move by a FileAlignment multiple; RVAs remain unchanged.
    Plan every edit before mutating the image. Malformed/unrepresentable layouts
    return False; callers retain their transaction/rollback behavior.
    """
    if not isinstance(additional, int) or additional < 1:
        return False
    pe = image.pe
    if not pe.sections:
        return False
    old_headers = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
    needed = pe.sections[-1].get_file_offset() + 40 * (additional + 1)
    if needed <= old_headers:
        return True
    alignment = int(pe.OPTIONAL_HEADER.FileAlignment)
    if not 0 < alignment <= 65536 or alignment & (alignment - 1):
        return False
    new_headers = (needed + alignment - 1) & ~(alignment - 1)
    virtual_starts = [int(section.VirtualAddress) for section in pe.sections]
    if not virtual_starts or new_headers > min(virtual_starts):
        return False
    extra = new_headers - old_headers
    if extra <= 0 or extra > 65536 or old_headers > len(image.data):
        return False

    edits = []

    def pointer(field, value):
        value = int(value)
        moved = value + extra if value >= old_headers and value else value
        field = field + extra if field >= old_headers else field
        if (
            not 0 <= moved <= 0xFFFFFFFF
            or not 0 <= field <= len(image.data) + extra - 4
        ):
            return False
        edits.append((field, moved))
        return True

    for section in pe.sections:
        start = section.get_file_offset()
        for delta, value in (
            (20, section.PointerToRawData),
            (24, section.PointerToRelocations),
            (28, section.PointerToLinenumbers),
        ):
            if not pointer(start + delta, value):
                return False
    if not pointer(
        pe.FILE_HEADER.get_file_offset() + 8, pe.FILE_HEADER.PointerToSymbolTable
    ):
        return False
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(directories) > 4:
        security = directories[4]
        if not pointer(security.get_file_offset(), security.VirtualAddress):
            return False
    if len(directories) > 6:
        debug = directories[6]
        if debug.VirtualAddress and debug.Size:
            if debug.Size % 28:
                return False
            location = None
            if debug.VirtualAddress + debug.Size <= old_headers:
                location = int(debug.VirtualAddress)
            else:
                for section in pe.sections:
                    delta = debug.VirtualAddress - section.VirtualAddress
                    if 0 <= delta and delta + debug.Size <= section.SizeOfRawData:
                        location = section.PointerToRawData + delta
                        break
            if location is None or location + debug.Size > len(image.data):
                return False
            for entry in range(location, location + debug.Size, 28):
                value = struct.unpack_from("<I", image.data, entry + 24)[0]
                if not pointer(entry + 24, value):
                    return False

    updated = bytearray(image.data[:old_headers])
    updated.extend(bytes(extra))
    updated.extend(image.data[old_headers:])
    for field, value in edits:
        struct.pack_into("<I", updated, field, value)
    struct.pack_into(
        "<I", updated, pe.OPTIONAL_HEADER.get_file_offset() + 60, new_headers
    )
    image.data[:] = updated
    image.reload()
    return True
