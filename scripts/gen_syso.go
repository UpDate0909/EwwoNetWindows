//go:build ignore

package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"
)

func main() {
	versionFlag := flag.String("version", "2.10.266", "Semantic version Major.Minor.Patch[.Build]")
	companyFlag := flag.String("company", "Ewwo", "CompanyName / Publisher")
	productFlag := flag.String("product", "EwwoNet", "ProductName")
	descFlag := flag.String("description", "EwwoNet Core Engine", "FileDescription")
	outFlag := flag.String("out", "cmd/ewwonet/rsrc_windows_amd64.syso", "Output .syso COFF object path")
	flag.Parse()

	v1, v2, v3, v4 := parseVer(*versionFlag)
	resData := buildVSVersionInfo(v1, v2, v3, v4, *versionFlag, *companyFlag, *productFlag, *descFlag)
	coff := buildRsrcCOFF(resData)

	if err := os.WriteFile(*outFlag, coff, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", *outFlag, err)
		os.Exit(1)
	}
}

func parseVer(s string) (uint16, uint16, uint16, uint16) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	var nums [4]uint16
	for i := 0; i < 4 && i < len(parts); i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil && n >= 0 && n <= 65535 {
			nums[i] = uint16(n)
		}
	}
	return nums[0], nums[1], nums[2], nums[3]
}

func utf16Null(s string) []byte {
	enc := utf16.Encode([]rune(s))
	buf := make([]byte, (len(enc)+1)*2)
	for i, c := range enc {
		binary.LittleEndian.PutUint16(buf[i*2:], c)
	}
	return buf
}

func pad4At(b *bytes.Buffer, baseOffset int) {
	for (baseOffset+b.Len())%4 != 0 {
		b.WriteByte(0)
	}
}

func writeNode(key string, wType uint16, val []byte, children ...[]byte) []byte {
	var body bytes.Buffer
	body.Write(utf16Null(key))
	if len(val) > 0 {
		pad4At(&body, 6)
		body.Write(val)
	}
	for _, c := range children {
		pad4At(&body, 6)
		body.Write(c)
	}
	var hdr [6]byte
	totalLen := uint16(6 + body.Len())
	valLen := uint16(len(val))
	if wType == 1 && len(val) > 0 {
		valLen = uint16(len(val) / 2)
	}
	binary.LittleEndian.PutUint16(hdr[0:2], totalLen)
	binary.LittleEndian.PutUint16(hdr[2:4], valLen)
	binary.LittleEndian.PutUint16(hdr[4:6], wType)

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(body.Bytes())
	return out.Bytes()
}

func stringEntry(k, v string) []byte {
	return writeNode(k, 1, utf16Null(v))
}

func buildVSVersionInfo(v1, v2, v3, v4 uint16, verStr, company, product, desc string) []byte {
	var ffi bytes.Buffer
	binary.Write(&ffi, binary.LittleEndian, uint32(0xFEEF04BD)) // dwSignature
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00010000)) // dwStrucVersion
	binary.Write(&ffi, binary.LittleEndian, (uint32(v1)<<16)|uint32(v2))
	binary.Write(&ffi, binary.LittleEndian, (uint32(v3)<<16)|uint32(v4))
	binary.Write(&ffi, binary.LittleEndian, (uint32(v1)<<16)|uint32(v2))
	binary.Write(&ffi, binary.LittleEndian, (uint32(v3)<<16)|uint32(v4))
	binary.Write(&ffi, binary.LittleEndian, uint32(0x3F))       // dwFileFlagsMask
	binary.Write(&ffi, binary.LittleEndian, uint32(0))          // dwFileFlags
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00040004)) // VOS_NT_WINDOWS32
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00000001)) // VFT_APP
	binary.Write(&ffi, binary.LittleEndian, uint32(0))          // VFT2
	binary.Write(&ffi, binary.LittleEndian, uint32(0))          // DateMS
	binary.Write(&ffi, binary.LittleEndian, uint32(0))          // DateLS

	fullVer := fmt.Sprintf("%d.%d.%d.%d", v1, v2, v3, v4)
	strTable := writeNode("040904B0", 1, nil,
		stringEntry("CompanyName", company),
		stringEntry("FileDescription", desc),
		stringEntry("FileVersion", fullVer),
		stringEntry("InternalName", "ewwonet_core.exe"),
		stringEntry("LegalCopyright", fmt.Sprintf("Copyright (C) 2026 %s", company)),
		stringEntry("OriginalFilename", "ewwonet_core.exe"),
		stringEntry("ProductName", product),
		stringEntry("ProductVersion", verStr),
	)
	sfi := writeNode("StringFileInfo", 1, nil, strTable)

	var trans [4]byte
	binary.LittleEndian.PutUint16(trans[0:2], 0x0409)
	binary.LittleEndian.PutUint16(trans[2:4], 0x04B0)
	varNode := writeNode("Translation", 0, trans[:])
	vfi := writeNode("VarFileInfo", 1, nil, varNode)

	return writeNode("VS_VERSION_INFO", 0, ffi.Bytes(), sfi, vfi)
}

func buildRsrcCOFF(resData []byte) []byte {
	// Layout of .rsrc:
	// 0..24:   Root Dir (16B) + Entry (ID=16 RT_VERSION -> 0x80000000|24)
	// 24..48:  Name Dir (16B) + Entry (ID=1 -> 0x80000000|48)
	// 48..72:  Lang Dir (16B) + Entry (ID=0x0409 -> 72)
	// 72..88:  DataEntry (16B): OffsetToData=88 (relocated ADDR32NB), Size=len(resData)
	// 88..end: resData (padded to 4B)
	const dataOffset = uint32(88)
	var rsrc bytes.Buffer

	writeDir := func(id uint32, offset uint32) {
		var d [16]byte
		binary.LittleEndian.PutUint16(d[14:16], 1) // NumberOfIdEntries
		rsrc.Write(d[:])
		var e [8]byte
		binary.LittleEndian.PutUint32(e[0:4], id)
		binary.LittleEndian.PutUint32(e[4:8], offset)
		rsrc.Write(e[:])
	}

	writeDir(16, 0x80000000|24)
	writeDir(1, 0x80000000|48)
	writeDir(0x0409, 72)

	var de [16]byte
	binary.LittleEndian.PutUint32(de[0:4], dataOffset)
	binary.LittleEndian.PutUint32(de[4:8], uint32(len(resData)))
	rsrc.Write(de[:])
	rsrc.Write(resData)
	pad4At(&rsrc, 0)

	rsrcBytes := rsrc.Bytes()
	const hdrLen = uint32(20 + 40)
	relocOff := hdrLen + uint32(len(rsrcBytes))
	symOff := relocOff + 10

	var out bytes.Buffer
	// IMAGE_FILE_HEADER (20B)
	binary.Write(&out, binary.LittleEndian, uint16(0x8664)) // AMD64
	binary.Write(&out, binary.LittleEndian, uint16(1))      // NumberOfSections
	binary.Write(&out, binary.LittleEndian, uint32(0))      // TimeDateStamp
	binary.Write(&out, binary.LittleEndian, symOff)         // PointerToSymbolTable
	binary.Write(&out, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	binary.Write(&out, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	binary.Write(&out, binary.LittleEndian, uint16(0))      // Characteristics

	// IMAGE_SECTION_HEADER (40B)
	var sec [40]byte
	copy(sec[0:8], ".rsrc")
	binary.LittleEndian.PutUint32(sec[16:20], uint32(len(rsrcBytes))) // SizeOfRawData
	binary.LittleEndian.PutUint32(sec[20:24], hdrLen)                 // PointerToRawData
	binary.LittleEndian.PutUint32(sec[24:28], relocOff)               // PointerToRelocations
	binary.LittleEndian.PutUint16(sec[32:34], 1)                      // NumberOfRelocations
	binary.LittleEndian.PutUint32(sec[36:40], 0x40000040)             // INITIALIZED_DATA | MEM_READ
	out.Write(sec[:])

	out.Write(rsrcBytes)

	// IMAGE_RELOCATION (10B) -> OffsetToData at byte 72
	binary.Write(&out, binary.LittleEndian, uint32(72)) // VirtualAddress inside .rsrc
	binary.Write(&out, binary.LittleEndian, uint32(0))  // SymbolTableIndex = 0 (.rsrc)
	binary.Write(&out, binary.LittleEndian, uint16(3))  // IMAGE_REL_AMD64_ADDR32NB

	// IMAGE_SYMBOL (18B)
	var sym [18]byte
	copy(sym[0:8], ".rsrc")
	binary.LittleEndian.PutUint16(sym[12:14], 1) // SectionNumber = 1
	sym[16] = 3                                  // IMAGE_SYM_CLASS_STATIC
	out.Write(sym[:])

	// StringTable (4B)
	binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes()
}
