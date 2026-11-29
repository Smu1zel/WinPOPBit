Run the regression suite from the repository root on Windows 8 or later with
Python 3.10+ and the project's `pefile` dependency installed:

```powershell
python -m unittest discover -s tests -v
```

The unit tests mock every subprocess call and use temporary files. They do not
mount WIMs, invoke BCDEdit, modify registry hives, or change boot settings.
They cover the real XML parser, command forwarding through both boot indexes and
multiple OS indexes, template loader selection, media stores, quoted arguments,
and WIM discard after a BCDEdit failure.

GitHub Actions runs this suite on Windows with Python 3.10 and 3.14 for pushes
and pull requests. CI enables the native integration test and checks that the
runner is elevated, so the BCDEdit test is executed rather than skipped.
The workflow can also be started manually after it is present on the default
branch. Pull requests from forks may require a maintainer to approve the run.

The optional integration test requires an elevated Windows terminal:

```powershell
$env:WINPOPBIT_TEST_BCDEDIT = '1'
python -m unittest discover -s tests -p test_bcd_integration.py -v
Remove-Item Env:WINPOPBIT_TEST_BCDEDIT
```

It creates a disposable BCD store under a temporary directory, adds multiple OS loaders
with explicit `nx OptIn` inheriting `nx AlwaysOff`, and no boot manager default.
It loads the actual Windows 10 NX XML profile, applies its commands, and verifies that
each loader now has explicit `nx AlwaysOff` and the requested boot menu policy.
It never targets the system store, firmware, or the real
Windows BCD-Template. This tests offline BCD writes; it does not establish that a
patched Windows installation boots on unsupported hardware.

See [VALIDATION.md](VALIDATION.md) for the recorded full ISO build, fresh
installation without NX, and two additional disk-only boot results.
