import struct

class ELFSection:
    def __init__(self, file,elf):
        self.elf = elf
        self.file = file
        self.section_headers = []
        self.section_names = {}

        endian = elf.endianness
        if endian == "little":
            self.endian_prefix = "<"
        elif endian == "big":
            self.endian_prefix = ">"

    # Read section header
    def read_section_headers(self):
        base = self.elf.e_shoff
        size =  self.elf.e_shentsize
        count = self.elf.e_shnum

        if self.elf.ei_class == 32:
            fmt = self.endian_prefix + "IIIIIIIIII"
        elif self.elf.ei_class == 64:
            fmt = self.endian_prefix + "IIQQQQIIQQ"

        for i in range(count):
            # go to the section header offset
            offset = base + i * size
            data = self.file[offset:offset+size]
            fields = struct.unpack(fmt, data)

            # {'sh_name': 0, 'sh_type': 0, 'sh_offset': 0, 'sh_size': 0}
            section = {
                "sh_name": fields[0],  # offset into .shstrtab
                "sh_type": fields[1],
                "sh_offset": fields[4],
                "sh_size": fields[5],
            }

            self.section_headers.append(section)
        

    def get_section_names(self):
        # index of the section header string table
        shstr_index = self.elf.e_shstrndx
        # we use this index to get the section header for the "string table"
        shstr_section = self.section_headers[shstr_index]

        offset = shstr_section["sh_offset"]
        size = shstr_section["sh_size"]

        string_table = self.file[offset:offset+size]
        for i,section in enumerate(self.section_headers):
            # offset into the string table
            name_offset = section["sh_name"]
            end = string_table.find(b'\x00', name_offset)
            name = string_table[name_offset:end].decode(errors='ignore')
            self.section_names[i] = name

    def get_section_type(self):
        