import os
import subprocess
import shutil
from .utils import (
    take_ownership_and_grant,
    clear_readonly,
    force_remove_tree,
)
from .patchers import PATCHER_REGISTRY
from .patchers.early_bugcheck import patch_winload_early_bugcheck_file
from .database import BlobDatabase
from .bcd import apply_bcd_commands
from .wimlib import run_wimlib


def _wim_rel(path: str) -> str:
    """Normalizes an image-relative path to backslash form without a leading separator."""
    return path.replace("/", "\\").strip("\\")


class WimMountSession:
    """
    Robust context manager for wimlib WIM operations.

    wimlib cannot mount images on Windows, so instead of a full mount the files the
    patch pipeline needs are extracted on demand into a staging directory (mount_dir),
    modified there, and written back with 'wimlib-imagex update' on commit().
    Guarantees that the staging directory and offline registry hives are safely
    cleaned up, even upon exceptions, keyboard interrupts (Ctrl+C), or fatal errors.
    """

    def __init__(self, wim_path: str, index: int, mount_dir: str):
        self.wim_path = wim_path
        self.index = index
        self.mount_dir = mount_dir
        self.mounted = False
        self.committed = False
        self.reg_loaded = False
        self._requested = set()

    def __enter__(self):
        force_remove_tree(self.mount_dir)
        os.makedirs(self.mount_dir, exist_ok=True)
        print(
            f"[*] Opening {os.path.basename(self.wim_path)} (Index {self.index}) -> staging {self.mount_dir}..."
        )
        res = run_wimlib(
            ["info", self.wim_path, self.index],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to open WIM: {self.wim_path} (Index {self.index})"
            )
        self.mounted = True
        return self

    def stage(self, *paths: str) -> bool:
        """
        Extracts the given image-relative paths (wildcards allowed) into the staging
        directory, preserving directory structure. Already-staged paths are skipped so
        earlier modifications are never overwritten. Returns True if every non-wildcard
        path now exists in the staging directory.
        """
        wanted = [_wim_rel(p) for p in paths]
        todo = [p for p in wanted if p.lower() not in self._requested]
        if todo:
            res = run_wimlib(
                ["extract", self.wim_path, self.index]
                + ["\\" + p for p in todo]
                + [
                    f"--dest-dir={self.mount_dir}",
                    "--preserve-dir-structure",
                    "--nullglob",
                ],
                capture_output=True,
                text=True,
                errors="replace",
            )
            if res.returncode != 0:
                raise RuntimeError(
                    f"wimlib-imagex extract failed for {self.wim_path} (Index {self.index}): "
                    f"{(res.stderr or res.stdout).strip()}"
                )
            self._requested.update(p.lower() for p in todo)
        return all(
            os.path.exists(os.path.join(self.mount_dir, p))
            for p in wanted
            if "*" not in p and "?" not in p
        )

    def apply_blobs(self, db: BlobDatabase, blobs_dir: str):
        """Applies all enabled WIM-scoped blobs to the staged WIM files using options from badblobs.xml."""
        enabled = [
            b for b in db.blobs.values() if b.enabled and b.scope in ("wim", "both")
        ]
        if enabled:
            self.stage(*[b.target for b in enabled])

        patched_inodes = set()

        for b_id, blob in db.blobs.items():
            if not blob.enabled or blob.scope not in ("wim", "both"):
                continue

            target_full_path = os.path.join(self.mount_dir, _wim_rel(blob.target))

            if blob.action == "patch":
                if blob.patcher in PATCHER_REGISTRY:
                    if os.path.exists(target_full_path):
                        st = os.stat(target_full_path)
                        inode_key = (st.st_dev, st.st_ino, blob.patcher) if st.st_ino else None
                        if inode_key and inode_key in patched_inodes:
                            print(
                                f"  [*] Target '{blob.target}' is hardlinked to an already-patched file for '{blob.patcher}'. Skipping duplicate patch."
                            )
                            continue
                        print(
                            f"  [+] Executing patch handler '{blob.patcher}' on '{b_id}' at {blob.target}..."
                        )
                        take_ownership_and_grant(target_full_path)
                        handler = PATCHER_REGISTRY[blob.patcher]
                        if not handler(
                            target_full_path, target_full_path, **blob.options
                        ):
                            raise RuntimeError(
                                f"Patch handler '{blob.patcher}' failed on '{b_id}' ({blob.target})."
                            )
                        if inode_key:
                            patched_inodes.add(inode_key)
                    else:
                        print(
                            f"  [-] Target '{blob.target}' not found in this image index. Skipping."
                        )
                else:
                    print(
                        f"  [-] Error: Unregistered patcher '{blob.patcher}' for blob '{b_id}'."
                    )

            elif blob.action == "replace":
                replacement_path = os.path.join(blobs_dir, blob.filename)
                if not os.path.exists(replacement_path):
                    print(
                        f"  [-] Warning: Replacement blob '{blob.filename}' missing. Skipping '{b_id}'."
                    )
                    continue

                if os.path.exists(target_full_path):
                    print(
                        f"  [+] Replacing blob '{b_id}' with {blob.filename} -> {blob.target}..."
                    )
                    take_ownership_and_grant(target_full_path)
                    shutil.copy2(replacement_path, target_full_path)
                else:
                    print(
                        f"  [-] Target '{blob.target}' does not exist in this image index. Skipping."
                    )

        # If ntoskrnl (or any enabled blob) enabled 'restore_early_bugcheck', also apply the
        # paired winload framebuffer pre-mapping and scratch-buffer expansion patch to all
        # present winload.exe / winload.efi binaries in this WIM image.
        if any(b.options.get("restore_early_bugcheck") is True for b in enabled):
            winload_targets = (
                "Windows/System32/boot/winload.exe",
                "Windows/System32/winload.exe",
                "Windows/System32/boot/winload.efi",
                "Windows/System32/winload.efi",
            )
            self.stage(*winload_targets)
            for wl_target in winload_targets:
                wl_full_path = os.path.join(self.mount_dir, _wim_rel(wl_target))
                if not os.path.exists(wl_full_path):
                    continue
                st = os.stat(wl_full_path)
                inode_key = (
                    (st.st_dev, st.st_ino, "early_bugcheck_winload")
                    if st.st_ino
                    else None
                )
                if inode_key and inode_key in patched_inodes:
                    print(
                        f"  [*] Target '{wl_target}' is hardlinked to an already-patched file for 'early_bugcheck_winload'. Skipping duplicate patch."
                    )
                    continue
                print(
                    f"  [+] Applying paired early bugcheck winload patch to {wl_target}..."
                )
                take_ownership_and_grant(wl_full_path)
                if not patch_winload_early_bugcheck_file(wl_full_path, wl_full_path):
                    raise RuntimeError(
                        f"Early bugcheck winload patch failed on '{wl_target}'."
                    )
                if inode_key:
                    patched_inodes.add(inode_key)

    def modify_offline_bcdtemplate(self, bcd_commands: list = None):
        bcdtemplate = os.path.join(self.mount_dir, "Windows", "System32", "config", "BCD-Template")
        self.stage(
            "Windows\\System32\\config\\BCD-Template",
            "Windows\\System32\\config\\BCD-Template.LOG*",
        )
        if not os.path.exists(bcdtemplate):
            return
            
        print("  [+] Configuring offline BCD-Template from the badblobs BCD profile...")
        apply_bcd_commands(bcdtemplate, bcd_commands, template=True)

    def modify_offline_registry(self):
        """
        Loads the offline SYSTEM hive (Windows\\System32\\config\\SYSTEM) into HKLM\\POP42_OfflineSystem
        """
        system_hive = os.path.join(
            self.mount_dir, "Windows", "System32", "config", "SYSTEM"
        )
        self.stage(
            "Windows\\System32\\config\\SYSTEM",
            "Windows\\System32\\config\\SYSTEM.LOG*",
        )
        if not os.path.exists(system_hive):
            return

        print("  [+] Configuring offline registry (disabling ReFS)...")
        # Ensure any leftover hive from a prior interrupted session is unloaded
        subprocess.run(
            ["reg.exe", "unload", "HKLM\\POP42_OfflineSystem"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        res = subprocess.run(
            ["reg.exe", "load", "HKLM\\POP42_OfflineSystem", system_hive],
            capture_output=True,
            text=True,
            errors="replace",
        )
        if res.returncode != 0:
            err_msg = ((res.stderr or "") + (res.stdout or "")).strip()
            print(
                f"  [-] Warning: Failed to load offline SYSTEM hive (exit {res.returncode}): {err_msg}"
            )
            return

        if res.returncode == 0:
            self.reg_loaded = True
            try:
                # Disable ReFS & ReFSv1 services (Start=4, remove BootFlags and Group) to prevent WinPE auto-load
                for srv in ("ReFS", "ReFSv1"):
                    for cs in ("ControlSet001", "ControlSet002"):
                        srv_key = f"HKLM\\POP42_OfflineSystem\\{cs}\\Services\\{srv}"
                        subprocess.run(
                            [
                                "reg.exe",
                                "add",
                                srv_key,
                                "/v",
                                "Start",
                                "/t",
                                "REG_DWORD",
                                "/d",
                                "4",
                                "/f",
                            ],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        # BootFlags=0x80 (CM_SERVICE_WINPE_BOOT_LOAD) forces WinPE to promote the driver to boot-start
                        subprocess.run(
                            ["reg.exe", "delete", srv_key, "/v", "BootFlags", "/f"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        # Remove from 'Boot File System' load order group
                        subprocess.run(
                            ["reg.exe", "delete", srv_key, "/v", "Group", "/f"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
            finally:
                # Unload hive to release file locks on the mount folder
                subprocess.run(
                    ["reg.exe", "unload", "HKLM\\POP42_OfflineSystem"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                self.reg_loaded = False

    def commit(self):
        """Writes every staged file back into the WIM image and removes the staging directory."""
        if self.mounted and not self.committed:
            print(
                f"[*] Committing changes to {os.path.basename(self.wim_path)} (Index {self.index})..."
            )
            commands = []
            for root, _dirs, files in os.walk(self.mount_dir):
                for f in files:
                    src = os.path.join(root, f)
                    rel = os.path.relpath(src, self.mount_dir)
                    commands.append(f'add "{src}" "\\{rel}"')

            if commands:
                res = run_wimlib(
                    ["update", self.wim_path, self.index],
                    input="\n".join(commands) + "\n",
                    text=True,
                    encoding="utf-8",
                )
                if res.returncode != 0:
                    raise RuntimeError("Failed to commit changes to WIM image.")
            self.committed = True
            self.mounted = False
            force_remove_tree(self.mount_dir)

    def __exit__(self, exc_type, exc_val, exc_tb):
        # Guarantee offline registry hive is unloaded
        if self.reg_loaded:
            subprocess.run(
                ["reg.exe", "unload", "HKLM\\POP42_OfflineSystem"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.reg_loaded = False

        # If an error occurred or commit() was not called, safely discard changes to prevent mount poisoning
        if self.mounted:
            print(
                f"[!] Exception or abort detected. Discarding changes for {self.mount_dir}..."
            )
            force_remove_tree(self.mount_dir)
            self.mounted = False
