import os
import shutil
import subprocess
from collections import defaultdict

from .bcd import apply_bcd_commands
from .core.engine import apply_popf_batch_to_file
from .core.profile import Profile, RegistryEntry
from .patchers import PATCHER_REGISTRY
from .utils import (
    force_remove_tree,
    take_ownership_and_grant,
)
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
        self._loaded_hives: set[str] = set()
        self._requested: set[str] = set()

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

    def apply_profile(self, profile: Profile, blobs_dir: str):
        """
        Applies all enabled WIM-scoped `[[apply]]` patches and `[[replace]]` files
        from `profile`. Multiple `.popf` specs targeting the same binary (or hardlinked
        inode) are batched into a single PE load / write / checksum pass.
        """
        wim_applies = [
            a for a in profile.applies if a.enabled and a.scope in ("wim", "both")
        ]
        wim_replaces = [
            r for r in profile.replaces if r.enabled and r.scope in ("wim", "both")
        ]

        all_targets: list[str] = []
        for entry in wim_applies:
            all_targets.extend(entry.targets)
        for entry in wim_replaces:
            all_targets.extend(entry.targets)
        if all_targets:
            self.stage(*dict.fromkeys(all_targets))

        # Group `.popf` patch specs by physical target file so each binary is loaded once
        file_batches: dict[str, list[tuple[str, str, dict]]] = defaultdict(list)
        target_order: list[str] = []
        seen_inodes: set[tuple] = set()

        for entry in wim_applies:
            handler = PATCHER_REGISTRY.get(entry.patch)
            if handler is None:
                print(
                    f"  [-] Error: Unregistered patch '{entry.patch}' for '{entry.id}'."
                )
                continue

            for target in entry.targets:
                full_path = os.path.join(self.mount_dir, _wim_rel(target))
                if not os.path.exists(full_path):
                    print(
                        f"  [-] Target '{target}' not found in this image index. Skipping."
                    )
                    continue

                st = os.stat(full_path)
                spec = getattr(handler, "__popf_spec__", None)
                dedup_id = spec.id if spec is not None else entry.patch
                inode_key = (st.st_dev, st.st_ino, dedup_id) if st.st_ino else None
                if inode_key and inode_key in seen_inodes:
                    print(
                        f"  [*] Target '{target}' is hardlinked to an already-queued file for '{dedup_id}'. Skipping duplicate."
                    )
                    continue
                if inode_key:
                    seen_inodes.add(inode_key)

                if full_path not in file_batches:
                    target_order.append(full_path)
                file_batches[full_path].append((entry.id, entry.patch, entry.options))

        for full_path in target_order:
            items = file_batches[full_path]
            rel_disp = os.path.relpath(full_path, self.mount_dir).replace("\\", "/")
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
                print(f"  [+] Applying [{names}] to {rel_disp}...")
                if not apply_popf_batch_to_file(full_path, full_path, popf_batch):
                    raise RuntimeError(f"Patch batch [{names}] failed on '{rel_disp}'.")

            for entry_id, patch_name, handler, opts in custom_items:
                print(
                    f"  [+] Executing custom patcher '{patch_name}' on '{entry_id}' at {rel_disp}..."
                )
                if not handler(full_path, full_path, **opts):
                    raise RuntimeError(
                        f"Patch handler '{patch_name}' failed on '{entry_id}' ({rel_disp})."
                    )

        # File replacements (e.g. 23H2 WindowsCodecs.dll / msxml6.dll)
        for entry in wim_replaces:
            replacement_path = os.path.join(blobs_dir, entry.file)
            if not os.path.exists(replacement_path):
                print(
                    f"  [-] Warning: Replacement file '{entry.file}' missing. Skipping '{entry.id}'."
                )
                continue
            for target in entry.targets:
                full_path = os.path.join(self.mount_dir, _wim_rel(target))
                if os.path.exists(full_path):
                    print(
                        f"  [+] Replacing '{entry.id}' with {entry.file} -> {target}..."
                    )
                    take_ownership_and_grant(full_path)
                    shutil.copy2(replacement_path, full_path)
                else:
                    print(
                        f"  [-] Target '{target}' does not exist in this image index. Skipping."
                    )

    def modify_offline_bcdtemplate(self, bcd_commands: list = None):
        bcdtemplate = os.path.join(
            self.mount_dir, "Windows", "System32", "config", "BCD-Template"
        )
        self.stage(
            "Windows\\System32\\config\\BCD-Template",
            "Windows\\System32\\config\\BCD-Template.LOG*",
        )
        if not os.path.exists(bcdtemplate):
            return

        print("  [+] Configuring offline BCD-Template from profile...")
        apply_bcd_commands(bcdtemplate, bcd_commands, template=True)

    def apply_offline_registry(self, registry_entries: list[RegistryEntry]):
        """
        Applies declarative `[[registry]]` edits from the active profile to offline
        Windows registry hives (e.g. disabling ReFS/ReFSv1 auto-load in SYSTEM).
        """
        enabled = [r for r in registry_entries if r.enabled]
        if not enabled:
            return

        by_hive: dict[str, list[RegistryEntry]] = defaultdict(list)
        for reg in enabled:
            by_hive[reg.hive.upper()].append(reg)

        for hive_name, entries in by_hive.items():
            hive_path = os.path.join(
                self.mount_dir, "Windows", "System32", "config", hive_name
            )
            self.stage(
                f"Windows\\System32\\config\\{hive_name}",
                f"Windows\\System32\\config\\{hive_name}.LOG*",
            )
            if not os.path.exists(hive_path):
                continue

            mount_key = f"HKLM\\POP42_Offline_{hive_name}"
            # Ensure any leftover hive from a prior interrupted session is unloaded
            subprocess.run(
                ["reg.exe", "unload", mount_key],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            res = subprocess.run(
                ["reg.exe", "load", mount_key, hive_path],
                capture_output=True,
                text=True,
                errors="replace",
            )
            if res.returncode != 0:
                err_msg = ((res.stderr or "") + (res.stdout or "")).strip()
                print(
                    f"  [-] Warning: Failed to load offline {hive_name} hive (exit {res.returncode}): {err_msg}"
                )
                continue

            self._loaded_hives.add(mount_key)
            try:
                for entry in entries:
                    label = entry.description or entry.id
                    print(
                        f"  [+] Applying offline registry tweak ({hive_name}): {label}..."
                    )
                    prefixes = entry.controlsets if entry.controlsets else ("",)
                    for prefix in prefixes:
                        for subkey in entry.keys:
                            rel_key = f"{prefix}\\{subkey}" if prefix else subkey
                            full_key = f"{mount_key}\\{rel_key}"
                            for val_name, val_int in entry.set_dword.items():
                                subprocess.run(
                                    [
                                        "reg.exe",
                                        "add",
                                        full_key,
                                        "/v",
                                        val_name,
                                        "/t",
                                        "REG_DWORD",
                                        "/d",
                                        str(val_int),
                                        "/f",
                                    ],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL,
                                )
                            for val_name, val_str in entry.set_string.items():
                                subprocess.run(
                                    [
                                        "reg.exe",
                                        "add",
                                        full_key,
                                        "/v",
                                        val_name,
                                        "/t",
                                        "REG_SZ",
                                        "/d",
                                        val_str,
                                        "/f",
                                    ],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL,
                                )
                            for val_name in entry.delete:
                                subprocess.run(
                                    [
                                        "reg.exe",
                                        "delete",
                                        full_key,
                                        "/v",
                                        val_name,
                                        "/f",
                                    ],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL,
                                )
            finally:
                subprocess.run(
                    ["reg.exe", "unload", mount_key],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                self._loaded_hives.discard(mount_key)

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
        for mount_key in list(self._loaded_hives):
            subprocess.run(
                ["reg.exe", "unload", mount_key],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self._loaded_hives.discard(mount_key)

        if self.mounted:
            print(
                f"[!] Exception or abort detected. Discarding changes for {self.mount_dir}..."
            )
            force_remove_tree(self.mount_dir)
            self.mounted = False
