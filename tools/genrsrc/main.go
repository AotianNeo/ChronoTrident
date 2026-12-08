// Pure-Go Windows PE resource (.syso) generator for ChronoTrident.
// Generates COFF object files with embedded RT_ICON, RT_GROUP_ICON, RT_VERSION,
// and RT_MANIFEST (Common-Controls v6 + PerMonitorV2 DPI + asInvoker) for both
// windows/amd64 and windows/arm64 with zero external tools or CGO.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	rtIcon      uint32 = 3
	rtGroupIcon uint32 = 14
	rtVersion   uint32 = 16
	rtManifest  uint32 = 24

	langEnUS uint32 = 0x0409

	machineAMD64 uint16 = 0x8664
	machineARM64 uint16 = 0xAA64

	relAMD64Addr32NB uint16 = 0x0003
	relARM64Addr32NB uint16 = 0x0002
)

type resItem struct {
	typeID uint32
	nameID uint32
	langID uint32
	data   []byte
}

func main() {
	verFlag := flag.String("version", "1.1.0", "Semantic version (e.g. v1.1.0 or 1.1.0)")
	outDir := flag.String("out", ".", "Output directory for rsrc_windows_*.syso")
	flag.Parse()

	v1, v2, v3, v4, verStr := parseVersion(*verFlag)

	items, err := buildResources(v1, v2, v3, v4, verStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "buildResources error: %v\n", err)
		os.Exit(1)
	}

	targets := []struct {
		arch    string
		machine uint16
		relType uint16
	}{
		{"amd64", machineAMD64, relAMD64Addr32NB},
		{"arm64", machineARM64, relARM64Addr32NB},
	}

	for _, t := range targets {
		coff := buildCOFF(t.machine, t.relType, items)
		outPath := filepath.Join(*outDir, fmt.Sprintf("rsrc_windows_%s.syso", t.arch))
		if err := os.WriteFile(outPath, coff, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s error: %v\n", outPath, err)
			os.Exit(1)
		}
		fmt.Printf("[+] Generated %s (%d bytes, version %s)\n", outPath, len(coff), verStr)
	}
}

func parseVersion(raw string) (uint16, uint16, uint16, uint16, string) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if idx := strings.IndexAny(s, "-+"); idx != -1 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	nums := [4]uint16{1, 1, 0, 0}
	for i := 0; i < len(parts) && i < 4; i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil && n >= 0 && n <= 65535 {
			nums[i] = uint16(n)
		}
	}
	verStr := fmt.Sprintf("%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3])
	return nums[0], nums[1], nums[2], nums[3], verStr
}

func buildResources(v1, v2, v3, v4 uint16, verStr string) ([]resItem, error) {
	var items []resItem

	// 1. Multi-resolution PNG-backed Vista+ icons (16, 32, 48, 256)
	sizes := []int{16, 32, 48, 256}
	var grpBuf bytes.Buffer
	// GRPICONDIR header: reserved(0), type(1=icon), count
	binary.Write(&grpBuf, binary.LittleEndian, uint16(0))
	binary.Write(&grpBuf, binary.LittleEndian, uint16(1))
	binary.Write(&grpBuf, binary.LittleEndian, uint16(len(sizes)))

	for idx, sz := range sizes {
		pngBytes, err := renderTridentIconPNG(sz)
		if err != nil {
			return nil, err
		}
		iconID := uint16(idx + 1)
		items = append(items, resItem{
			typeID: rtIcon,
			nameID: uint32(iconID),
			langID: langEnUS,
			data:   pngBytes,
		})
		// GRPICONDIRENTRY (14 bytes)
		dim := byte(sz)
		if sz >= 256 {
			dim = 0
		}
		grpBuf.WriteByte(dim)                                      // bWidth
		grpBuf.WriteByte(dim)                                      // bHeight
		grpBuf.WriteByte(0)                                        // bColorCount
		grpBuf.WriteByte(0)                                        // bReserved
		binary.Write(&grpBuf, binary.LittleEndian, uint16(1))      // wPlanes
		binary.Write(&grpBuf, binary.LittleEndian, uint16(32))     // wBitCount
		binary.Write(&grpBuf, binary.LittleEndian, uint32(len(pngBytes)))
		binary.Write(&grpBuf, binary.LittleEndian, iconID)         // nID
	}

	items = append(items, resItem{
		typeID: rtGroupIcon,
		nameID: 1,
		langID: langEnUS,
		data:   grpBuf.Bytes(),
	})

	// 2. VS_VERSION_INFO
	verBytes := buildVersionInfo(v1, v2, v3, v4, verStr)
	items = append(items, resItem{
		typeID: rtVersion,
		nameID: 1,
		langID: langEnUS,
		data:   verBytes,
	})

	// 3. Application Manifest:
	//    - asInvoker (CRITICAL: must NOT be requireAdministrator because Windows Kernel
	//      invokes chronotrident.exe --ifeo under standard user tokens when launching IE!)
	//    - Common-Controls 6.0 for native Win11 Fluent controls & UAC shield buttons
	//    - PerMonitorV2 DPI awareness for crisp HiDPI rendering
	manifest := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity version="%s" processorArchitecture="*" name="AotianNeo.ChronoTrident" type="win32"/>
  <description>ChronoTrident - Zero-Tamper Runtime Subsystem Resurrector</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>
`, verStr)

	items = append(items, resItem{
		typeID: rtManifest,
		nameID: 1,
		langID: langEnUS,
		data:   []byte(manifest),
	})

	return items, nil
}

// renderTridentIconPNG procedurally renders a crisp anti-aliased ChronoTrident emblem
// (deep cosmic navy rounded squircle + glowing electric cyan/blue orbital ring + golden-white trident).
func renderTridentIconPNG(size int) ([]byte, error) {
	// 4x supersampling for crisp anti-aliased edges at every icon size
	const ss = 4
	w := size * ss
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	fw := float64(w)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					// Normalized coordinates in [-1, 1]
					nx := ((float64(px*ss+sx) + 0.5) / fw)*2.0 - 1.0
					ny := ((float64(py*ss+sy) + 0.5) / fw)*2.0 - 1.0
					c := sampleIconPixel(nx, ny)
					a := float64(c.A) / 255.0
					rSum += float64(c.R) * a
					gSum += float64(c.G) * a
					bSum += float64(c.B) * a
					aSum += a
				}
			}
			samples := float64(ss * ss)
			avgA := aSum / samples
			if avgA <= 0.001 {
				img.SetNRGBA(px, py, color.NRGBA{0, 0, 0, 0})
			} else {
				img.SetNRGBA(px, py, color.NRGBA{
					R: clampU8(rSum / aSum),
					G: clampU8(gSum / aSum),
					B: clampU8(bSum / aSum),
					A: clampU8(avgA * 255.0),
				})
			}
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sampleIconPixel(x, y float64) color.NRGBA {
	// Rounded square SDF (radius 0.24, half-extent 0.90)
	ax, ay := math.Abs(x)-0.66, math.Abs(y)-0.66
	dx, dy := math.Max(ax, 0), math.Max(ay, 0)
	sdBox := math.Hypot(dx, dy) + math.Min(math.Max(ax, ay), 0) - 0.24
	if sdBox > 0 {
		return color.NRGBA{0, 0, 0, 0}
	}

	// Background diagonal gradient: deep slate-navy (#0A1628) -> electric cobalt (#0D3B78)
	t := clamp01((x*0.45 + y*0.55 + 1.0) * 0.5)
	r := lerp(10, 14, t)
	g := lerp(24, 62, t)
	b := lerp(48, 128, t)

	// Subtle top-left specular glow
	glowDist := math.Hypot(x+0.35, y+0.45)
	glow := math.Exp(-glowDist * glowDist * 2.6)
	r += glow * 26
	g += glow * 88
	b += glow * 135

	// Outer subtle glass rim
	if sdBox > -0.045 {
		rim := clamp01((sdBox + 0.045) / 0.045)
		r = lerp(r, 72, rim*0.45)
		g = lerp(g, 195, rim*0.45)
		b = lerp(b, 255, rim*0.45)
	}

	// Chrono orbital arc (tilted elliptical ring in cyan-gold)
	// Rotate by -28 degrees
	ca, sa := math.Cos(-0.48), math.Sin(-0.48)
	rx := x*ca - y*sa
	ry := x*sa + y*ca
	ell := math.Hypot(rx/0.68, ry/0.26)
	ringDist := math.Abs(ell - 1.0)
	if ringDist < 0.14 && !(ry > 0 && math.Abs(rx) < 0.25) {
		ringAlpha := clamp01(1.0 - ringDist/0.14)
		r = lerp(r, 56, ringAlpha*0.85)
		g = lerp(g, 208, ringAlpha*0.85)
		b = lerp(b, 255, ringAlpha*0.85)
	}

	// Trident silhouette (centered, crisp geometric prongs)
	inTrident := false
	// Main center shaft
	if math.Abs(x) <= 0.065 && y >= -0.46 && y <= 0.58 {
		inTrident = true
	}
	// Center spearhead tip
	if y >= -0.68 && y <= -0.42 && math.Abs(x) <= (y+0.68)*0.48 {
		inTrident = true
	}
	// Crossbar connecting outer prongs (curved U-brace)
	if y >= 0.04 && y <= 0.17 && math.Abs(x) <= 0.42 {
		inTrident = true
	}
	// Left & right vertical prongs
	if (math.Abs(x-0.36) <= 0.058 || math.Abs(x+0.36) <= 0.058) && y >= -0.34 && y <= 0.14 {
		inTrident = true
	}
	// Left & right spearhead tips
	if y >= -0.52 && y <= -0.30 {
		wTip := (y + 0.52) * 0.44
		if math.Abs(x-0.36) <= wTip || math.Abs(x+0.36) <= wTip {
			inTrident = true
		}
	}
	// Base pommel diamond
	if math.Abs(x)+math.Abs(y-0.58) <= 0.12 {
		inTrident = true
	}

	if inTrident {
		// Luminous silver-white to ice-cyan vertical gradient
		tg := clamp01((y + 0.68) / 1.36)
		r = lerp(255, 195, tg)
		g = lerp(255, 240, tg)
		b = lerp(255, 255, tg)
	}

	return color.NRGBA{clampU8(r), clampU8(g), clampU8(b), 255}
}

func lerp(a, b, t float64) float64 { return a + (b-a)*t }
func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
func clampU8(v float64) uint8 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(math.Round(v))
}

// buildVersionInfo constructs a standard Windows VS_VERSION_INFO resource block.
func buildVersionInfo(v1, v2, v3, v4 uint16, verStr string) []byte {
	// VS_FIXEDFILEINFO (52 bytes)
	var ffi bytes.Buffer
	binary.Write(&ffi, binary.LittleEndian, uint32(0xFEEF04BD))              // dwSignature
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00010000))              // dwStrucVersion
	binary.Write(&ffi, binary.LittleEndian, (uint32(v1)<<16)|uint32(v2))     // dwFileVersionMS
	binary.Write(&ffi, binary.LittleEndian, (uint32(v3)<<16)|uint32(v4))     // dwFileVersionLS
	binary.Write(&ffi, binary.LittleEndian, (uint32(v1)<<16)|uint32(v2))     // dwProductVersionMS
	binary.Write(&ffi, binary.LittleEndian, (uint32(v3)<<16)|uint32(v4))     // dwProductVersionLS
	binary.Write(&ffi, binary.LittleEndian, uint32(0x3F))                    // dwFileFlagsMask
	binary.Write(&ffi, binary.LittleEndian, uint32(0))                       // dwFileFlags
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00040004))              // dwFileOS (VOS_NT_WINDOWS32)
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00000001))              // dwFileType (VFT_APP)
	binary.Write(&ffi, binary.LittleEndian, uint32(0))                       // dwFileSubtype
	binary.Write(&ffi, binary.LittleEndian, uint32(0))                       // dwFileDateMS
	binary.Write(&ffi, binary.LittleEndian, uint32(0))                       // dwFileDateLS

	kvPairs := [][2]string{
		{"CompanyName", "ChronoTrident Project"},
		{"FileDescription", "ChronoTrident - Zero-Tamper IE & Trident Resurrector"},
		{"FileVersion", verStr},
		{"InternalName", "chronotrident"},
		{"LegalCopyright", "MIT License - ChronoTrident Contributors"},
		{"OriginalFilename", "chronotrident.exe"},
		{"ProductName", "ChronoTrident"},
		{"ProductVersion", verStr},
	}

	var strChildren bytes.Buffer
	for _, kv := range kvPairs {
		pad4(&strChildren)
		strChildren.Write(verStringNode(kv[0], kv[1]))
	}
	strTable := verNode("040904B0", nil, 1, strChildren.Bytes())
	stringFileInfo := verNode("StringFileInfo", nil, 1, strTable)

	var translation bytes.Buffer
	binary.Write(&translation, binary.LittleEndian, uint16(0x0409)) // English US
	binary.Write(&translation, binary.LittleEndian, uint16(0x04B0)) // Unicode (1200)
	varChild := verNode("Translation", translation.Bytes(), 0, nil)
	varFileInfo := verNode("VarFileInfo", nil, 1, varChild)

	var rootChildren bytes.Buffer
	rootChildren.Write(stringFileInfo)
	pad4(&rootChildren)
	rootChildren.Write(varFileInfo)

	return verNode("VS_VERSION_INFO", ffi.Bytes(), 0, rootChildren.Bytes())
}

func verStringNode(key, val string) []byte {
	valW := utf16Bytes(val + "\x00")
	// wValueLength for string nodes is in WORDs (UTF-16 code units including NUL)
	return verNodeRaw(key, valW, uint16(len(valW)/2), 1, nil)
}

func verNode(key string, val []byte, typ uint16, children []byte) []byte {
	return verNodeRaw(key, val, uint16(len(val)), typ, children)
}

func verNodeRaw(key string, val []byte, valLen uint16, typ uint16, children []byte) []byte {
	var body bytes.Buffer
	body.Write(utf16Bytes(key + "\x00"))
	// Total offset so far = 6 + body.Len(); align to 4 bytes before value
	for (6+body.Len())%4 != 0 {
		body.WriteByte(0)
	}
	if len(val) > 0 {
		body.Write(val)
	}
	if len(children) > 0 {
		for (6+body.Len())%4 != 0 {
			body.WriteByte(0)
		}
		body.Write(children)
	}

	totalLen := uint16(6 + body.Len())
	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, totalLen)
	binary.Write(&out, binary.LittleEndian, valLen)
	binary.Write(&out, binary.LittleEndian, typ)
	out.Write(body.Bytes())
	return out.Bytes()
}

func utf16Bytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return b
}

func pad4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

// buildCOFF builds a minimal PE/COFF object file containing a .rsrc section.
func buildCOFF(machine, relocType uint16, items []resItem) []byte {
	// Group items: typeID -> nameID -> langID -> data
	typeMap := make(map[uint32]map[uint32]map[uint32][]byte)
	for _, it := range items {
		if typeMap[it.typeID] == nil {
			typeMap[it.typeID] = make(map[uint32]map[uint32][]byte)
		}
		if typeMap[it.typeID][it.nameID] == nil {
			typeMap[it.typeID][it.nameID] = make(map[uint32][]byte)
		}
		typeMap[it.typeID][it.nameID][it.langID] = it.data
	}

	typeIDs := sortedKeys(typeMap)

	// Layout calculation:
	// 1. Root directory (16 + 8*len(typeIDs))
	// 2. Name directories (one per typeID)
	// 3. Lang directories (one per typeID/nameID)
	// 4. Data entries (16 bytes each, one per leaf)
	// 5. Raw data payloads (4-byte aligned)
	offset := uint32(16 + 8*len(typeIDs))

	nameDirOff := make(map[uint32]uint32)
	for _, tid := range typeIDs {
		nameDirOff[tid] = offset
		offset += uint32(16 + 8*len(typeMap[tid]))
	}

	type nameKey struct{ t, n uint32 }
	langDirOff := make(map[nameKey]uint32)
	for _, tid := range typeIDs {
		for _, nid := range sortedKeys(typeMap[tid]) {
			langDirOff[nameKey{tid, nid}] = offset
			offset += uint32(16 + 8*len(typeMap[tid][nid]))
		}
	}

	type leafKey struct{ t, n, l uint32 }
	var leaves []leafKey
	dataEntryOff := make(map[leafKey]uint32)
	for _, tid := range typeIDs {
		for _, nid := range sortedKeys(typeMap[tid]) {
			for _, lid := range sortedKeys(typeMap[tid][nid]) {
				k := leafKey{tid, nid, lid}
				leaves = append(leaves, k)
				dataEntryOff[k] = offset
				offset += 16
			}
		}
	}

	rawDataOff := make(map[leafKey]uint32)
	for _, k := range leaves {
		if offset%4 != 0 {
			offset += 4 - (offset % 4)
		}
		rawDataOff[k] = offset
		offset += uint32(len(typeMap[k.t][k.n][k.l]))
	}
	if offset%4 != 0 {
		offset += 4 - (offset % 4)
	}

	// Emit .rsrc bytes
	var rsrc bytes.Buffer
	writeDirHeader := func(idCount uint16) {
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Characteristics
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // TimeDateStamp
		binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MajorVersion
		binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MinorVersion
		binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
		binary.Write(&rsrc, binary.LittleEndian, idCount)   // NumberOfIdEntries
	}

	// Level 1: Types
	writeDirHeader(uint16(len(typeIDs)))
	for _, tid := range typeIDs {
		binary.Write(&rsrc, binary.LittleEndian, tid)
		binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000)|nameDirOff[tid])
	}

	// Level 2: Names
	for _, tid := range typeIDs {
		nids := sortedKeys(typeMap[tid])
		writeDirHeader(uint16(len(nids)))
		for _, nid := range nids {
			binary.Write(&rsrc, binary.LittleEndian, nid)
			binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000)|langDirOff[nameKey{tid, nid}])
		}
	}

	// Level 3: Languages
	for _, tid := range typeIDs {
		for _, nid := range sortedKeys(typeMap[tid]) {
			lids := sortedKeys(typeMap[tid][nid])
			writeDirHeader(uint16(len(lids)))
			for _, lid := range lids {
				binary.Write(&rsrc, binary.LittleEndian, lid)
				binary.Write(&rsrc, binary.LittleEndian, dataEntryOff[leafKey{tid, nid, lid}])
			}
		}
	}

	// Data entries + collect relocations
	var relocs []uint32
	for _, k := range leaves {
		relocs = append(relocs, uint32(rsrc.Len()))
		data := typeMap[k.t][k.n][k.l]
		binary.Write(&rsrc, binary.LittleEndian, rawDataOff[k])
		binary.Write(&rsrc, binary.LittleEndian, uint32(len(data)))
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // CodePage
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Reserved
	}

	// Raw payloads
	for _, k := range leaves {
		pad4(&rsrc)
		rsrc.Write(typeMap[k.t][k.n][k.l])
	}
	pad4(&rsrc)

	rsrcBytes := rsrc.Bytes()

	// Assemble COFF object
	const (
		coffHdrSize = 20
		secHdrSize  = 40
	)
	rawDataPtr := uint32(coffHdrSize + secHdrSize)
	relocPtr := rawDataPtr + uint32(len(rsrcBytes))
	symTabPtr := relocPtr + uint32(len(relocs)*10)

	var coff bytes.Buffer

	// COFF File Header (20 bytes)
	binary.Write(&coff, binary.LittleEndian, machine)
	binary.Write(&coff, binary.LittleEndian, uint16(1)) // NumberOfSections
	binary.Write(&coff, binary.LittleEndian, uint32(0)) // TimeDateStamp
	binary.Write(&coff, binary.LittleEndian, symTabPtr) // PointerToSymbolTable
	binary.Write(&coff, binary.LittleEndian, uint32(1)) // NumberOfSymbols
	binary.Write(&coff, binary.LittleEndian, uint16(0)) // SizeOfOptionalHeader
	binary.Write(&coff, binary.LittleEndian, uint16(0)) // Characteristics

	// Section Header ".rsrc" (40 bytes)
	coff.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	binary.Write(&coff, binary.LittleEndian, uint32(0))              // VirtualSize
	binary.Write(&coff, binary.LittleEndian, uint32(0))              // VirtualAddress
	binary.Write(&coff, binary.LittleEndian, uint32(len(rsrcBytes))) // SizeOfRawData
	binary.Write(&coff, binary.LittleEndian, rawDataPtr)             // PointerToRawData
	binary.Write(&coff, binary.LittleEndian, relocPtr)               // PointerToRelocations
	binary.Write(&coff, binary.LittleEndian, uint32(0))              // PointerToLinenumbers
	binary.Write(&coff, binary.LittleEndian, uint16(len(relocs)))    // NumberOfRelocations
	binary.Write(&coff, binary.LittleEndian, uint16(0))              // NumberOfLinenumbers
	binary.Write(&coff, binary.LittleEndian, uint32(0x40000040))     // INITIALIZED_DATA | MEM_READ

	// Section Raw Data
	coff.Write(rsrcBytes)

	// Relocations (10 bytes each)
	for _, rvaOff := range relocs {
		binary.Write(&coff, binary.LittleEndian, rvaOff)    // VirtualAddress
		binary.Write(&coff, binary.LittleEndian, uint32(0)) // SymbolTableIndex (".rsrc")
		binary.Write(&coff, binary.LittleEndian, relocType) // Type
	}

	// Symbol Table (1 entry = 18 bytes)
	coff.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	binary.Write(&coff, binary.LittleEndian, uint32(0)) // Value
	binary.Write(&coff, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	binary.Write(&coff, binary.LittleEndian, uint16(0)) // Type
	coff.WriteByte(3)                                   // StorageClass = IMAGE_SYM_CLASS_STATIC
	coff.WriteByte(0)                                   // NumberOfAuxSymbols

	// String Table (4 bytes length)
	binary.Write(&coff, binary.LittleEndian, uint32(4))

	return coff.Bytes()
}

func sortedKeys[V any](m map[uint32]V) []uint32 {
	ks := make([]uint32, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	return ks
}
