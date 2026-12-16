import os
import sys
import struct
import subprocess
import shutil
import re
import urllib.request
from .utils import (
    get_app_dir,
    clear_readonly,
    safe_replace_file,
    take_ownership_and_grant,
    require_admin,
    force_remove_tree,
    urlopen_verified,
)
from collections import defaultdict
from .wim import WimMountSession
from .wimlib import find_wimlib, run_wimlib, get_image_indexes
from .sevenzip import find_7zip, extract_iso
from .core.engine import apply_popf_batch_to_file
from .core.profile import Profile
from .bcd import apply_bcd_commands
from .patchers import PATCHER_REGISTRY


def get_oscdimg_version(bin_path: str) -> float:
    """
    Returns the oscdimg version as a float (e.g. 2.56, 2.55) or 0.0 if cannot be determined.
    v2.55 or higher is strictly required for El Torito multi-platform UEFI + BIOS bootdata.
    """
    if not bin_path or not os.path.exists(bin_path):
        return 0.0
    try:
        res = subprocess.run([bin_path], capture_output=True, text=True)
        m = re.search(r"(?i)OSCDIMG\s+([0-9]+\.[0-9]+)", res.stdout)
        if m:
            return float(m.group(1))
    except Exception:
        pass
    return 0.0


def download_adk_oscdimg(target_dir: str) -> str:
    """
    Downloads the official Microsoft ADK oscdimg cabinet (~74 KB) directly from
    Microsoft CDN and extracts oscdimg.exe (x64 v2.56) using Windows built-in expand.exe.

    This eliminates the need to bundle third-party copyrighted binaries or install
    the full 5 GB Windows ADK suite.
    """
    os.makedirs(target_dir, exist_ok=True)
    out_exe = os.path.join(target_dir, "oscdimg.exe")

    # Check if already present and valid
    if os.path.exists(out_exe) and get_oscdimg_version(out_exe) >= 2.55:
        return out_exe

    cab_url = "http://download.microsoft.com/download/2/d/9/2d9c8902-3fcd-48a6-a22a-432b08bed61e/ADK/Installers/bbf55224a0290f00676ddc410f004498.cab"
    temp_cab = os.path.join(target_dir, "oscdimg_adk.cab")
    temp_extract = os.path.join(target_dir, "temp_expand")

    print("[*] Compatible oscdimg (v2.55+) not found locally.")
    print(
        "[*] Downloading official Microsoft ADK Deployment payload (~74 KB) from Microsoft CDN..."
    )

    req = urllib.request.Request(cab_url, headers={"User-Agent": "Burn"})
    try:
        with urlopen_verified(req, timeout=30) as resp, open(temp_cab, "wb") as f:
            f.write(resp.read())
        print("[+] Download complete. Extracting oscdimg.exe using expand.exe...")

        os.makedirs(temp_extract, exist_ok=True)
        subprocess.run(
            ["expand.exe", temp_cab, "-F:*", temp_extract],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        # Raw payload filename inside Microsoft ADK cabinet
        raw_payload = os.path.join(temp_extract, "fild40c79d789d460e48dc1cbd485d6fc2e")
        if os.path.exists(raw_payload):
            safe_replace_file(raw_payload, out_exe)
            ver = get_oscdimg_version(out_exe)
            print(f"[+] Successfully extracted and configured: {out_exe} (v{ver})")
            return out_exe
        else:
            raise RuntimeError(
                "Expected payload binary not found in extracted cabinet."
            )
    except Exception as e:
        print(f"[-] Failed to download/extract ADK oscdimg from Microsoft CDN: {e}")
        return None
    finally:
        # Clean up temporary cabinet and extraction files
        if os.path.exists(temp_cab):
            try:
                os.remove(temp_cab)
            except Exception:
                pass
        if os.path.exists(temp_extract):
            shutil.rmtree(temp_extract, ignore_errors=True)


def find_oscdimg(custom_path: str = None) -> str:
    """
    Locates the Microsoft CD/DVD mastering utility (oscdimg.exe).

    1. Validates custom_path if specified (must be >= 2.55).
    2. Checks local ./tools/oscdimg.exe directory.
    3. Searches Windows ADK installations, MiniTool, and system PATH.
    4. If found version is < 2.55, warns the user that El Torito dual-boot is unsupported.
    5. If not found or too old, automatically downloads the 74 KB ADK payload from Microsoft.
    """
    app_dir = get_app_dir()
    tools_dir = os.path.join(app_dir, "tools")
    local_tool = os.path.join(tools_dir, "oscdimg.exe")

    # 1. User-supplied custom path
    if custom_path and os.path.exists(custom_path):
        ver = get_oscdimg_version(custom_path)
        if ver >= 2.55:
            return custom_path
        print(
            f"[-] Warning: Custom oscdimg at '{custom_path}' is version {ver} (< 2.55)."
        )

    # 2. Local tools directory
    if os.path.exists(local_tool):
        ver = get_oscdimg_version(local_tool)
        if ver >= 2.55:
            return local_tool

    # 3. Standard system locations
    candidates = [
        r"C:\Program Files (x86)\Windows Kits\10\Assessment and Deployment Kit\Deployment Tools\amd64\oscdimg.exe",
        r"C:\Program Files\Windows Kits\10\Assessment and Deployment Kit\Deployment Tools\amd64\oscdimg.exe",
        r"C:\Program Files (x86)\Windows Kits\11\Assessment and Deployment Kit\Deployment Tools\amd64\oscdimg.exe",
        r"C:\Program Files\MiniTool Partition Wizard 13\oscdimg.exe",
        r"C:\Program Files\MiniTool Partition Wizard 12\oscdimg.exe",
    ]
    path_which = shutil.which("oscdimg.exe")
    if path_which and path_which not in candidates:
        candidates.append(path_which)

    for p in candidates:
        if os.path.exists(p):
            ver = get_oscdimg_version(p)
            if ver >= 2.55:
                return p
            else:
                print(
                    f"[-] Notice: Found oscdimg at '{p}' but version {ver} is too old (< 2.55). UEFI dual-boot requires v2.55+."
                )

    # 4. Automatic on-demand download from Microsoft CDN
    return download_adk_oscdimg(tools_dir)


def apply_iso_profile(iso_files_dir: str, profile: Profile, blobs_dir: str):
    """
    Applies enabled ISO-scoped (`scope="iso"` or `scope="both"`) patches and
    replacements directly to files inside the extracted ISO media directory
    (e.g. `sources\\appraiser*.dll`, `sources\\setupplatform.dll`, `sources\\hwreqchk.dll`).
    Multiple `.popf` specs targeting the same file are batched into a single pass.
    """
    if not profile:
        return

    iso_applies = [
        a for a in profile.applies if a.enabled and a.scope in ("iso", "both")
    ]
    iso_replaces = [
        r for r in profile.replaces if r.enabled and r.scope in ("iso", "both")
    ]
    if not iso_applies and not iso_replaces:
        return

    print("\n" + "=" * 70)
    print("STEP 2B: Patching ISO Setup Files (In-Place Upgrade Compatibility)")
    print("=" * 70)

    file_batches: dict[str, list[tuple[str, str, dict]]] = defaultdict(list)
    target_order: list[str] = []

    for entry in iso_applies:
        if entry.patch not in PATCHER_REGISTRY:
            print(
                f"  [-] Error: Unregistered patch '{entry.patch}' for ISO entry '{entry.id}'."
            )
            continue
        for target in entry.targets:
            rel_target = target.replace("/", os.sep).lstrip("\\/")
            full_path = os.path.join(iso_files_dir, rel_target)
            if not os.path.exists(full_path):
                print(f"  [-] ISO target '{target}' not found in media. Skipping.")
                continue
            if full_path not in file_batches:
                target_order.append(full_path)
            file_batches[full_path].append((entry.id, entry.patch, entry.options))

    for full_path in target_order:
        items = file_batches[full_path]
        rel_disp = os.path.relpath(full_path, iso_files_dir).replace("\\", "/")
        clear_readonly(full_path)
        take_ownership_and_grant(full_path)

        popf_batch = []
        custom_items = []
        for entry_id, patch_name, opts in items:
            handler = PATCHER_REGISTRY[patch_name]
            spec = getattr(handler, "__popf_spec__", None)
            if spec is not None:
                popf_batch.append((spec, opts))
            else:
                custom_items.append((entry_id, patch_name, handler, opts))

        if popf_batch:
            names = ", ".join(s.id for s, _ in popf_batch)
            print(f"  [+] Applying [{names}] to ISO file {rel_disp}...")
            if not apply_popf_batch_to_file(full_path, full_path, popf_batch):
                raise RuntimeError(
                    f"Patch batch [{names}] failed on ISO file '{rel_disp}'."
                )

        for entry_id, patch_name, handler, opts in custom_items:
            print(
                f"  [+] Executing custom patcher '{patch_name}' on ISO file '{entry_id}' at {rel_disp}..."
            )
            if not handler(full_path, full_path, **opts):
                raise RuntimeError(
                    f"Patch handler '{patch_name}' failed on ISO file '{entry_id}' ({rel_disp})."
                )

    for entry in iso_replaces:
        replacement_path = os.path.join(blobs_dir, entry.file)
        if not os.path.exists(replacement_path):
            print(
                f"  [-] Warning: Replacement file '{entry.file}' missing. Skipping ISO entry '{entry.id}'."
            )
            continue
        for target in entry.targets:
            rel_target = target.replace("/", os.sep).lstrip("\\/")
            full_path = os.path.join(iso_files_dir, rel_target)
            if not os.path.exists(full_path):
                print(f"  [-] ISO target '{target}' does not exist in media. Skipping.")
                continue
            print(
                f"  [+] Replacing ISO file '{entry.id}' with {entry.file} -> {target}..."
            )
            clear_readonly(full_path)
            take_ownership_and_grant(full_path)
            shutil.copy2(replacement_path, full_path)


def modify_bcd_stores(iso_files_dir: str, bcd_commands: list = None):
    """
    Configures both BIOS (boot\\bcd) and UEFI (efi\\microsoft\\boot\\bcd) BCD stores on the ISO
    using commands defined in the active `.profile` (or default fallback commands):
    - Disables integrity checks and enables testsigning/advancedoptions for the boot loader ({default}).
    - Enables the legacy F8 boot menu (bootmenupolicy legacy) so users can see loading bar progress in real time.
    """
    bcd_paths = [
        os.path.join(iso_files_dir, "boot", "bcd"),
        os.path.join(iso_files_dir, "efi", "microsoft", "boot", "bcd"),
    ]
    for bcd in bcd_paths:
        if os.path.exists(bcd):
            print(f"[+] Patching BCD store: {bcd}")
            try:
                # Clear Read-Only file attribute copied from the source media
                os.chmod(bcd, 0o777)
            except Exception:
                pass

            apply_bcd_commands(bcd, bcd_commands)


def _format_bytes(num_bytes: int) -> str:
    """Formats a byte count into a human-readable GB/MB string."""
    gb = num_bytes / (1024**3)
    if gb >= 1.0:
        return f"{gb:.2f} GB"
    mb = num_bytes / (1024**2)
    return f"{mb:.2f} MB"


def _get_input_size(input_path: str) -> int:
    """Returns the total size in bytes of an input ISO file or extracted directory."""
    if os.path.isfile(input_path):
        return os.path.getsize(input_path)
    if os.path.isdir(input_path):
        total = 0
        for root, _dirs, files in os.walk(input_path):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
        return total
    return 0


def _nearest_existing_dir(path: str) -> str:
    """Walks up from path until an existing directory is found (for shutil.disk_usage)."""
    cur = os.path.abspath(path)
    while not os.path.exists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return cur


def check_free_disk_space(input_iso: str, work_dir: str, output_iso: str):
    """
    Ensures the target workspace drive has at least 3x the input ISO size free
    (and, if output_iso is on a different drive, that drive has at least 1x free).
    Exits with an error message if free space is insufficient.
    """
    input_size = _get_input_size(input_iso)
    if input_size <= 0:
        return

    required_work = input_size * 3
    work_check_dir = _nearest_existing_dir(work_dir)
    work_drive = os.path.splitdrive(work_check_dir)[0].upper() or work_check_dir
    work_free = shutil.disk_usage(work_check_dir).free

    if work_free < required_work:
        print(
            f"[-] Error: Insufficient free disk space on {work_drive} for workspace '{work_dir}'!"
        )
        print(
            f"    Available: {_format_bytes(work_free)} | Required: {_format_bytes(required_work)} "
            f"(3x input ISO size: {_format_bytes(input_size)})"
        )
        sys.exit(1)

    print(
        f"[+] Disk space check ({work_drive}): {_format_bytes(work_free)} free "
        f"(required: {_format_bytes(required_work)}, 3x input size)."
    )

    out_check_dir = _nearest_existing_dir(os.path.dirname(os.path.abspath(output_iso)))
    out_drive = os.path.splitdrive(out_check_dir)[0].upper() or out_check_dir
    if out_drive != work_drive:
        required_out = input_size
        out_free = shutil.disk_usage(out_check_dir).free
        if out_free < required_out:
            print(
                f"[-] Error: Insufficient free disk space on {out_drive} for output ISO '{output_iso}'!"
            )
            print(
                f"    Available: {_format_bytes(out_free)} | Required: {_format_bytes(required_out)} "
                f"(1x input ISO size: {_format_bytes(input_size)})"
            )
            sys.exit(1)
        print(
            f"[+] Output drive disk space check ({out_drive}): {_format_bytes(out_free)} free "
            f"(required: {_format_bytes(required_out)})."
        )


def extract_eltorito_boot_images(iso_path: str, out_dir: str) -> tuple:
    """
    Parses the ISO9660 El Torito Boot Catalog of `iso_path` and extracts any
    BIOS (platform 0x00) and UEFI (platform 0xEF) boot images into `out_dir`.
    Returns `(bios_img_path, uefi_img_path)` (either may be None if absent).

    Used as a fallback when an ISO (such as unofficial/custom builds like
    Sun Valley 32 / build 22000 x86) embeds its El Torito boot images without
    also storing boot\\etfsboot.com or efi\\microsoft\\boot\\efisys.bin inside
    the UDF filesystem.
    """
    bios_out = None
    uefi_out = None
    if not iso_path or not os.path.isfile(iso_path):
        return (None, None)

    SECTOR = 2048
    try:
        with open(iso_path, "rb") as f:
            catalog_lba = None
            for sec in range(16, 48):
                f.seek(sec * SECTOR)
                vd = f.read(SECTOR)
                if len(vd) < 0x4B:
                    break
                vd_type = vd[0]
                if vd_type == 0xFF:
                    break
                if (
                    vd_type == 0x00
                    and vd[1:6] == b"CD001"
                    and vd[7:30] == b"EL TORITO SPECIFICATION"
                ):
                    catalog_lba = struct.unpack_from("<I", vd, 0x47)[0]
                    break

            if not catalog_lba:
                return (None, None)

            f.seek(catalog_lba * SECTOR)
            cat = f.read(SECTOR)
            if len(cat) < 64 or cat[0] != 0x01:
                return (None, None)

            os.makedirs(out_dir, exist_ok=True)
            entries = []
            # Initial/Default entry at offset 32 uses the platform ID from the Validation Entry (cat[1])
            init_plat = cat[1]
            if cat[32] == 0x88:
                sec_cnt = struct.unpack_from("<H", cat, 32 + 6)[0]
                load_lba = struct.unpack_from("<I", cat, 32 + 8)[0]
                entries.append((init_plat, sec_cnt, load_lba))

            # Walk subsequent Section Headers (0x90 / 0x91) and their Section Entries
            off = 64
            while off + 32 <= len(cat):
                hdr_id = cat[off]
                if hdr_id not in (0x90, 0x91):
                    break
                sec_plat = cat[off + 1]
                num_ent = struct.unpack_from("<H", cat, off + 2)[0]
                off += 32
                for _ in range(num_ent):
                    if off + 32 > len(cat):
                        break
                    if cat[off] == 0x88:
                        sec_cnt = struct.unpack_from("<H", cat, off + 6)[0]
                        load_lba = struct.unpack_from("<I", cat, off + 8)[0]
                        entries.append((sec_plat, sec_cnt, load_lba))
                    off += 32
                if hdr_id == 0x91:
                    break

            for plat, sec_cnt, load_lba in entries:
                if load_lba == 0:
                    continue
                size_bytes = (sec_cnt * 512) if sec_cnt > 0 else 4096
                f.seek(load_lba * SECTOR)
                img_bytes = f.read(size_bytes)
                # For UEFI FAT images where sec_cnt was encoded as 0/1, inspect FAT BPB total sectors
                if plat == 0xEF and len(img_bytes) >= 512 and size_bytes <= 4096:
                    bps = struct.unpack_from("<H", img_bytes, 11)[0]
                    tot16 = struct.unpack_from("<H", img_bytes, 19)[0]
                    tot32 = struct.unpack_from("<I", img_bytes, 32)[0]
                    tot = tot16 or tot32
                    if (
                        bps in (512, 1024, 2048, 4096)
                        and 0 < tot * bps <= 64 * 1024 * 1024
                    ):
                        f.seek(load_lba * SECTOR)
                        img_bytes = f.read(tot * bps)

                if plat == 0x00 and bios_out is None:
                    bios_out = os.path.join(out_dir, "eltorito_etfsboot.com")
                    with open(bios_out, "wb") as out_f:
                        out_f.write(img_bytes)
                elif plat == 0xEF and uefi_out is None:
                    uefi_out = os.path.join(out_dir, "eltorito_efisys.bin")
                    with open(uefi_out, "wb") as out_f:
                        out_f.write(img_bytes)
    except Exception as e:
        print(
            f"[-] Warning: Failed to parse El Torito boot catalog from {iso_path}: {e}"
        )

    return (bios_out, uefi_out)


def build_iso(
    input_iso: str,
    output_iso: str,
    work_dir: str,
    profile: Profile,
    blobs_dir: str,
    selected_index: int = None,
    boot_only: bool = False,
    clean: bool = False,
    oscdimg_path: str = None,
    wimlib_path: str = None,
    sevenzip_path: str = None,
    no_pause: bool = False,
):
    """
    Orchestrates the complete automated ISO build pipeline:
    1. Elevates process privileges if needed.
    2. Extracts the source Windows ISO with 7-Zip (or copies an extracted folder).
    3. Patches boot.wim with the active `.profile` (batched `.popf` + replacements + offline registry).
    4. Patches install.wim / install.esd (Main OS + nested winre.wim recovery environment).
    5. Patches ISO-scoped setup files and modifies ISO BCD stores.
    6. Rebuilds dual-boot (UEFI + BIOS) bootable ISO using oscdimg.
    """
    require_admin()

    bcd_commands = profile.bcd_commands if profile else None

    oscdimg_bin = find_oscdimg(oscdimg_path)
    if not oscdimg_bin:
        print(
            "[-] Error: 'oscdimg.exe' not found! Please install the Windows ADK or specify --oscdimg-path."
        )
        sys.exit(1)

    print(f"[+] Using oscdimg: {oscdimg_bin}")

    wimlib_bin = find_wimlib(wimlib_path)
    if not wimlib_bin:
        print(
            "[-] Error: 'wimlib-imagex.exe' not found and could not be downloaded. Specify --wimlib-path."
        )
        sys.exit(1)

    print(f"[+] Using wimlib: {wimlib_bin}")

    sevenzip_bin = find_7zip(sevenzip_path)
    if not sevenzip_bin:
        print(
            "[-] Error: '7z.exe' not found and could not be downloaded. Install 7-Zip or specify --7z-path."
        )
        sys.exit(1)

    print(f"[+] Using 7-Zip: {sevenzip_bin}")

    iso_files_dir = os.path.join(work_dir, "iso_files")
    mount_dir = os.path.join(work_dir, "mount")
    re_mount_dir = os.path.join(work_dir, "mountRE")
    local_boot_wim = os.path.join(work_dir, "boot.wim")
    local_install_wim = os.path.join(work_dir, "install.wim")

    os.makedirs(work_dir, exist_ok=True)

    # Clean up any lingering staging folders and registry handles from previous runs
    for hive_key in (
        "HKLM\\POP42_Offline_SYSTEM",
        "HKLM\\POP42_Offline_SOFTWARE",
        "HKLM\\POP42_OfflineSystem",
    ):
        subprocess.run(
            ["reg.exe", "unload", hive_key],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    force_remove_tree(mount_dir)
    force_remove_tree(re_mount_dir)

    if clean and os.path.exists(iso_files_dir):
        print(
            f"[*] --clean specified. Wiping existing ISO workspace files: {iso_files_dir}..."
        )
        clear_readonly(iso_files_dir)
        shutil.rmtree(iso_files_dir, ignore_errors=True)

    # Verify sufficient free disk space (at least 3x the input ISO size) before extraction
    check_free_disk_space(input_iso, work_dir, output_iso)

    # Extract or copy source ISO media
    sources_dir = os.path.join(iso_files_dir, "sources")
    has_install = os.path.exists(
        os.path.join(sources_dir, "install.wim")
    ) or os.path.exists(os.path.join(sources_dir, "install.esd"))

    if has_install:
        print(f"[*] Reusing existing workspace ISO files in: {iso_files_dir}")
    else:
        if input_iso.lower().endswith(".iso") and os.path.isfile(input_iso):
            print(f"[*] Extracting source ISO with 7-Zip: {input_iso}...")
            try:
                extract_iso(input_iso, iso_files_dir)
            except Exception as e:
                print(f"[-] Error: Failed to extract source ISO: {input_iso} ({e})")
                sys.exit(1)

            # 7-Zip's ISO9660 handler exposes El Torito boot images as a virtual [BOOT] folder
            shutil.rmtree(os.path.join(iso_files_dir, "[BOOT]"), ignore_errors=True)

            # Clear read-only attributes inherited from ISO filesystem
            clear_readonly(iso_files_dir)
        elif os.path.isdir(input_iso):
            print(f"[*] Copying ISO directory structure from: {input_iso}...")
            os.makedirs(iso_files_dir, exist_ok=True)
            res = subprocess.run(
                ["robocopy", input_iso, iso_files_dir, "/E", "/MT:8", "/R:1", "/W:1"],
                stdout=subprocess.DEVNULL,
            )
            if res.returncode >= 8:
                raise RuntimeError(
                    f"robocopy failed copying '{input_iso}' to '{iso_files_dir}' (exit code {res.returncode})."
                )
            clear_readonly(iso_files_dir)
        else:
            print(f"[-] Error: Invalid input ISO path: {input_iso}")
            sys.exit(1)

    # -------------------------------------------------------------------------
    # PART 1: PATCH BOOT.WIM (Index 1 for Windows PE used for install/upgrade and Index 2 for Windows Setup Wizard)
    # -------------------------------------------------------------------------
    src_boot_wim = os.path.join(iso_files_dir, "sources", "boot.wim")
    if not os.path.exists(src_boot_wim):
        raise FileNotFoundError(f"boot.wim not found in {src_boot_wim}")

    print("\n" + "=" * 70)
    print("STEP 1: Patching boot.wim (Windows PE / Setup Environment)")
    print("=" * 70)
    clear_readonly(src_boot_wim)
    shutil.copy2(src_boot_wim, local_boot_wim)
    clear_readonly(local_boot_wim)

    boot_indexes = get_image_indexes(local_boot_wim)
    if not boot_indexes:
        raise RuntimeError(f"No indexes found in {local_boot_wim}")

    for boot_idx in boot_indexes:
        print(f"\n[*] Patching boot.wim Index {boot_idx}...")
        with WimMountSession(
            local_boot_wim, index=boot_idx, mount_dir=mount_dir
        ) as session:
            session.apply_profile(profile, blobs_dir)
            session.modify_offline_bcdtemplate(bcd_commands)
            session.apply_offline_registry(profile.registry)
            session.commit()

    # Rebuild to drop the superseded file data left behind by in-place updates
    run_wimlib(["optimize", local_boot_wim], check=True)
    safe_replace_file(local_boot_wim, src_boot_wim)
    print("[+] boot.wim patched successfully.")

    # -------------------------------------------------------------------------
    # PART 2: PATCH INSTALL IMAGE (install.wim / install.esd)
    # -------------------------------------------------------------------------
    if not boot_only:
        print("\n" + "=" * 70)
        print("STEP 2: Patching Main OS Image (install.wim / install.esd)")
        print("=" * 70)

        is_esd = False
        install_img = os.path.join(iso_files_dir, "sources", "install.wim")
        if not os.path.exists(install_img):
            install_img = os.path.join(iso_files_dir, "sources", "install.esd")
            is_esd = True

        if not os.path.exists(install_img):
            raise FileNotFoundError(
                "Could not find install.wim or install.esd in sources!"
            )

        clear_readonly(install_img)

        # Query all image indexes using wimlib
        found_indexes = get_image_indexes(install_img)

        if not found_indexes:
            raise RuntimeError(f"No indexes found in {install_img}")

        if selected_index is not None and selected_index not in found_indexes:
            raise ValueError(
                f"Requested OS index {selected_index} not found in {install_img}. "
                f"Available indexes: {found_indexes}"
            )

        target_indexes = (
            [selected_index] if selected_index is not None else found_indexes
        )
        print(f"[+] Target OS Indexes to patch: {target_indexes}")

        if is_esd or (selected_index is not None and len(found_indexes) > 1):
            if is_esd:
                print(
                    "[*] Detected read-only install.esd. Converting selected indexes to local install.wim..."
                )
            else:
                print(
                    f"[*] Exporting only Index {selected_index} to local install.wim (removing other indexes)..."
                )
            if os.path.exists(local_install_wim):
                clear_readonly(local_install_wim)
                os.remove(local_install_wim)
            for idx in target_indexes:
                print(f"  [+] Exporting Index {idx}...")
                export_cmd = ["export", install_img, idx, local_install_wim]
                if is_esd:
                    export_cmd.append("--compress=LZX")
                run_wimlib(export_cmd, check=True)
            wim_indexes = list(range(1, len(target_indexes) + 1))
        else:
            shutil.copy2(install_img, local_install_wim)
            clear_readonly(local_install_wim)
            wim_indexes = target_indexes

        # Mount and patch each selected OS index
        for idx, orig_idx in zip(wim_indexes, target_indexes):
            if idx != orig_idx:
                print(
                    f"\n[*] Mounting and patching install.wim Index {idx} (exported from source Index {orig_idx})..."
                )
            else:
                print(f"\n[*] Mounting and patching install.wim Index {idx}...")
            with WimMountSession(
                local_install_wim, index=idx, mount_dir=mount_dir
            ) as session:
                session.apply_profile(profile, blobs_dir)
                session.modify_offline_bcdtemplate(bcd_commands)
                session.apply_offline_registry(profile.registry)

                # Patch nested WinRE (Windows Recovery Environment) inside the OS image
                winre_path = os.path.join(
                    mount_dir, "Windows", "System32", "Recovery", "winre.wim"
                )
                if session.stage("Windows\\System32\\Recovery\\winre.wim"):
                    take_ownership_and_grant(winre_path)
                    clear_readonly(winre_path)
                    print(f"  [*] Patching nested Recovery Image (winre.wim)...")
                    with WimMountSession(
                        winre_path, index=1, mount_dir=re_mount_dir
                    ) as re_session:
                        re_session.apply_profile(profile, blobs_dir)
                        re_session.modify_offline_bcdtemplate(bcd_commands)
                        re_session.apply_offline_registry(profile.registry)
                        re_session.commit()
                    run_wimlib(["optimize", winre_path], check=True)

                session.commit()

        # Rebuild to drop the superseded file data left behind by in-place updates
        print("[*] Optimizing install.wim...")
        run_wimlib(["optimize", local_install_wim], check=True)

        # Replace the original install image in the ISO folder
        if is_esd:
            clear_readonly(install_img)
            os.remove(install_img)  # Remove original install.esd
        dest_install_wim = os.path.join(iso_files_dir, "sources", "install.wim")
        safe_replace_file(local_install_wim, dest_install_wim)
        print("[+] Install image patch complete.")

    # -------------------------------------------------------------------------
    # PART 2B: PATCH ISO ROOT SETUP FILES (e.g. sources\appraiser*.dll, sources\setupplatform.dll)
    # -------------------------------------------------------------------------
    apply_iso_profile(iso_files_dir, profile, blobs_dir)

    # -------------------------------------------------------------------------
    # PART 3: BCD STORES CONFIGURATION
    # -------------------------------------------------------------------------
    print("\n" + "=" * 70)
    print("STEP 3: Modifying ISO BCD Stores")
    print("=" * 70)
    modify_bcd_stores(iso_files_dir, bcd_commands)

    # -------------------------------------------------------------------------
    # PART 4: REBUILD BOOTABLE ISO
    # -------------------------------------------------------------------------
    print("\n" + "=" * 70)
    print("STEP 4: Rebuilding Bootable ISO")
    print("=" * 70)
    etfsboot = os.path.join(iso_files_dir, "boot", "etfsboot.com")
    efisys = os.path.join(iso_files_dir, "efi", "microsoft", "boot", "efisys.bin")
    eltorito_dir = os.path.join(work_dir, "eltorito_boot")

    if (not os.path.exists(etfsboot) or not os.path.exists(efisys)) and (
        input_iso.lower().endswith(".iso") and os.path.isfile(input_iso)
    ):
        el_bios, el_uefi = extract_eltorito_boot_images(input_iso, eltorito_dir)
        if not os.path.exists(etfsboot) and el_bios:
            print(
                f"[*] boot\\etfsboot.com not in UDF tree; extracted BIOS boot image from El Torito catalog ({os.path.getsize(el_bios)} bytes)."
            )
            etfsboot = el_bios
        if not os.path.exists(efisys) and el_uefi:
            print(
                f"[*] efi\\microsoft\\boot\\efisys.bin not in UDF tree; extracted UEFI boot image from El Torito catalog ({os.path.getsize(el_uefi)} bytes)."
            )
            efisys = el_uefi

    has_bios = os.path.exists(etfsboot)
    has_uefi = os.path.exists(efisys)
    if has_bios and has_uefi:
        # El Torito multi-boot: BIOS (p0) + UEFI (pEF)
        bootdata = f"-bootdata:2#p0,e,b{etfsboot}#pEF,e,b{efisys}"
    elif has_bios:
        print("[*] efisys.bin not found; building BIOS-only bootable ISO.")
        bootdata = f"-bootdata:1#p0,e,b{etfsboot}"
    elif has_uefi:
        print("[*] etfsboot.com not found; building UEFI-only bootable ISO.")
        bootdata = f"-bootdata:1#pEF,e,b{efisys}"
    else:
        raise FileNotFoundError(
            f"Neither BIOS ({etfsboot}) nor UEFI ({efisys}) boot image found in extracted media."
        )

    out_parent = os.path.dirname(os.path.abspath(output_iso))
    if out_parent:
        os.makedirs(out_parent, exist_ok=True)

    # -u2 -udfver102 (UDF 1.02 filesystem standard for Windows installation media)
    oscdimg_args = [
        oscdimg_bin,
        "-m",
        "-o",
        "-u2",
        "-udfver102",
        bootdata,
        iso_files_dir,
        output_iso,
    ]

    print(f"[*] Running oscdimg to generate: {output_iso}...")
    subprocess.run(oscdimg_args, check=True)

    # Build succeeded: remove the extracted ISO files, staging folders and working WIMs,
    # then the workspace folder itself. Only items this build creates are deleted, so a
    # custom --work-dir that holds other files (or the output ISO) is left in place.
    print(f"[*] Cleaning up build workspace: {work_dir}...")
    for path in (iso_files_dir, mount_dir, re_mount_dir, eltorito_dir):
        force_remove_tree(path)
    for path in (local_boot_wim, local_install_wim):
        if os.path.exists(path):
            clear_readonly(path)
            try:
                os.remove(path)
            except Exception:
                pass
    try:
        os.rmdir(work_dir)  # only succeeds if nothing else is left inside
    except OSError:
        if os.path.exists(work_dir):
            print(
                f"[*] Left {work_dir} in place because it still contains other files."
            )

    print("\n" + "=" * 70)
    print("SUCCESS: Patched ISO built successfully!")
    print(f"Output File: {os.path.abspath(output_iso)}")
    print("=" * 70)
    if not no_pause:
        print("Press any key to exit...", end="", flush=True)
        try:
            import msvcrt

            msvcrt.getch()
        except Exception:
            input()  # no console attached (e.g. redirected input): fall back to Enter
        print()
