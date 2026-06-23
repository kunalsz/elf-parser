ELF Parser

A Python library for high level ELF parsing, emulation, and abstraction, inspired by `pefile`. 

While libraries like `pyelftools` provide robust low level access to raw ELF headers and structures, they stop short of providing automated analysis utilities. This library bridges the gap, allowing reverse engineers, malware analysts, and tool developers to interact with ELF files seamlessly through Virtual Addresses (VA), Relative Virtual Addresses (RVA), unified linear memory maps, and section wrappers.

## Features

- **`pefile`-inspired API**: Clean, high-level attributes for easy introspection.
- **RVA/VA to File Offset Mapping**: Translate addresses effortlessly across the binary without manually walking program headers (`PT_LOAD`).
- **Robust Section/Segment Helpers**: Linearized data extraction even when sections span multiple segments or strings are scatter-loaded.
- **String and Data Extractors**: Easily pull data or strings from specific virtual addresses without knowing which section holds them.