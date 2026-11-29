"""Run the installed assessment CLI against an empty PCI fixture in the smoke container."""

# ruff: noqa: INP001 -- Standalone probe run from the metadata-driven runtime harness.

import runpy
import tempfile
from pathlib import Path

main = runpy.run_path("/usr/lib/strukturbo/nvidia-provider.py")["main"]
with tempfile.TemporaryDirectory(dir="/tmp") as pci_fixture:
    main.__globals__["PCI"] = Path(pci_fixture)
    main()
