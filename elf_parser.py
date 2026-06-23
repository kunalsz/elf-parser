MAGIC = b"\x7fELF"

from elf_section import ELFSection
import struct

def read_file(path) -> bytes:
    with open(path, "rb") as f:
        return f.read()

path = "/home/kali/Desktop/gsoc/flare-floss/tests/data/src/decode-base64/bin/test-decode-base64"
file = read_file(path)
class ELF:
    def __init__(self, file:bytes):
        self.file = file
        if file[:4] != MAGIC:
            raise ValueError("Not an ELF file")
        self._parse_header()
        self.elf_section = ELFSection(self.file,self)

    def _parse_header(self):
        header_bytes = self.file[:64]
        HEADER_TABLE = "16sHHIQQQIHHHHHH"
        ENDIAN_PREFIX = "<" 

        # The binary type : 1 byte
        ei_class = header_bytes[4]
        if ei_class == 1:
            self.ei_class = 32
            header_bytes = header_bytes[:52]  # ELF32 header is 52 bytes
            HEADER_TABLE = "16sHHIIIIIHHHHHH"
        elif ei_class == 2:
            self.ei_class = 64
        else:
            raise ValueError("Unknown ELF class")
        
        # Data Encoding : 1 byte
        ei_data = header_bytes[5]
        if ei_data == 1:
            self.endianness = "little"
        elif ei_data == 2:
            self.endianness = "big"
            ENDIAN_PREFIX = ">"
        else:
            raise ValueError("Unknown ELF data encoding")
        

        fmt = ENDIAN_PREFIX + HEADER_TABLE
        unpacked = struct.unpack(fmt, header_bytes)

        (
            self.e_ident,
            self.e_type,
            self.e_machine,
            self.e_version,
            self.e_entry,
            self.e_phoff,
            self.e_shoff,
            self.e_flags,
            self.e_ehsize,
            self.e_phentsize,
            self.e_phnum,
            self.e_shentsize,
            self.e_shnum,
            self.e_shstrndx,
        ) = unpacked
        
        """# Type : 2 bytes
        if e_type == 0:
            self.e_type = "No file type"
        elif e_type == 1:
            self.e_type = "Relocatable file"
        elif e_type == 2:
            self.e_type = "Executable file"
        elif e_type == 3:
            self.e_type = "Shared object file"
        elif e_type == 4:
            self.e_type = "Core file"
        else:
            self.e_type = f"Unknown file type: {e_type}"""
        
    def get_sections(self):
        self.elf_section.read_section_headers()
        return self.elf_section.section_headers
    
    def get_section_names(self):
        self.elf_section.get_section_names()
        return self.elf_section.section_names
    
    



elf = ELF(file)
if elf:
    print(f"ELF Class: {elf.ei_class}-bit")
    print(f"Endianness: {elf.endianness}")
    print(f"Entry point: {hex(elf.e_entry)}")
    print(f"Section header offset: {elf.e_shoff}")
    print(f"Number of section headers: {elf.e_shnum}")
    print(f"Size of section header entry: {elf.e_shentsize}")
    print(f"Section header string table index: {elf.e_shstrndx}")

    section_headers = elf.get_sections()
    print(section_headers)

    section_names = elf.get_section_names()
    print(section_names)

