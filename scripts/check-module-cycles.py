#!/usr/bin/env python3
"""Check explicit crate::module references between the library's top-level modules."""
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
import re
import sys

src = Path(__file__).resolve().parents[1] / "src"
modules = set(re.findall(r"^(?:pub )?mod (\w+);", (src / "lib.rs").read_text(), re.M))
edges = {}
for module in sorted(modules):
    file = src / f"{module}.rs"
    sources = sorted((src / module).rglob("*.rs"))
    if file.exists():
        sources.append(file)
    dependencies = set()
    for source in sources:
        for line in source.read_text().splitlines():
            if not line.lstrip().startswith("//"):
                dependencies.update(re.findall(r"\bcrate::(\w+)", line))
    edges[module] = dependencies.intersection(modules) - {module}

try:
    tuple(TopologicalSorter(edges).static_order())
except CycleError as error:
    sys.exit("Library module cycle: " + " -> ".join(reversed(error.args[1])))
