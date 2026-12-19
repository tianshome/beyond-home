// Package qr implements a pure Go, zero-dependency ISO/IEC 18004 QR Code encoder
// (Byte mode, Error Correction Level M, Versions 1-10) ported from src/qr.ts,
// with compact half-block ANSI terminal rendering.
package qr

import (
	"fmt"
	"strings"
)

type versionSpec struct {
	version             int
	size                int
	totalCodewords      int
	dataCodewords       int
	ecCodewordsPerBlock int
	groups              [][2]int // {numBlocks, dataCodewordsPerBlock}
	alignmentCenters    []int
	remainderBits       int
}

// ISO/IEC 18004 Table 9 (ECC Level M) & Annex E Table E.1 (alignment centers).
var versionSpecs = []versionSpec{
	{version: 1, size: 21, totalCodewords: 26, dataCodewords: 16, ecCodewordsPerBlock: 10, groups: [][2]int{{1, 16}}, alignmentCenters: nil, remainderBits: 0},
	{version: 2, size: 25, totalCodewords: 44, dataCodewords: 28, ecCodewordsPerBlock: 16, groups: [][2]int{{1, 28}}, alignmentCenters: []int{6, 18}, remainderBits: 7},
	{version: 3, size: 29, totalCodewords: 70, dataCodewords: 44, ecCodewordsPerBlock: 26, groups: [][2]int{{1, 44}}, alignmentCenters: []int{6, 22}, remainderBits: 7},
	{version: 4, size: 33, totalCodewords: 100, dataCodewords: 64, ecCodewordsPerBlock: 18, groups: [][2]int{{2, 32}}, alignmentCenters: []int{6, 26}, remainderBits: 7},
	{version: 5, size: 37, totalCodewords: 134, dataCodewords: 86, ecCodewordsPerBlock: 24, groups: [][2]int{{2, 43}}, alignmentCenters: []int{6, 30}, remainderBits: 7},
	{version: 6, size: 41, totalCodewords: 172, dataCodewords: 108, ecCodewordsPerBlock: 16, groups: [][2]int{{4, 27}}, alignmentCenters: []int{6, 34}, remainderBits: 7},
	{version: 7, size: 45, totalCodewords: 196, dataCodewords: 124, ecCodewordsPerBlock: 18, groups: [][2]int{{4, 31}}, alignmentCenters: []int{6, 22, 38}, remainderBits: 0},
	{version: 8, size: 49, totalCodewords: 242, dataCodewords: 154, ecCodewordsPerBlock: 22, groups: [][2]int{{2, 38}, {2, 39}}, alignmentCenters: []int{6, 24, 42}, remainderBits: 0},
	{version: 9, size: 53, totalCodewords: 292, dataCodewords: 182, ecCodewordsPerBlock: 22, groups: [][2]int{{3, 36}, {2, 37}}, alignmentCenters: []int{6, 26, 46}, remainderBits: 0},
	{version: 10, size: 57, totalCodewords: 346, dataCodewords: 216, ecCodewordsPerBlock: 26, groups: [][2]int{{4, 43}, {1, 44}}, alignmentCenters: []int{6, 28, 50}, remainderBits: 0},
}

// ECC Level M format indicator bits (ISO/IEC 18004 Table 12: L=01, M=00, Q=11, H=10).
const (
	eccFormatBitsM = 0b00
	ansiQuietZone  = 2
)

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		root := gfExp[i]
		for j := 0; j < len(poly); j++ {
			next[j] ^= poly[j]
			next[j+1] ^= gfMul(poly[j], root)
		}
		poly = next
	}
	return poly
}

func rsComputeRemainder(data []byte, ecCount int) []byte {
	gen := rsGeneratorPoly(ecCount)
	rem := make([]byte, ecCount)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecCount-1] = 0
		if factor != 0 {
			for j := 0; j < ecCount; j++ {
				rem[j] ^= gfMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

func selectVersion(byteLength int) (versionSpec, error) {
	for _, spec := range versionSpecs {
		countBits := 8
		if spec.version > 9 {
			countBits = 16
		}
		totalBitsNeeded := 4 + countBits + byteLength*8
		if totalBitsNeeded <= spec.dataCodewords*8 {
			return spec, nil
		}
	}
	return versionSpec{}, fmt.Errorf("QR input length (%d bytes) exceeds Version 10 ECC-M capacity (213 bytes)", byteLength)
}

type bitBuffer struct {
	bits []byte
}

func (b *bitBuffer) append(value, length int) {
	for i := length - 1; i >= 0; i-- {
		b.bits = append(b.bits, byte((value>>uint(i))&1))
	}
}

func (b *bitBuffer) toBytes() []byte {
	byteCount := (len(b.bits) + 7) / 8
	out := make([]byte, byteCount)
	for i, bit := range b.bits {
		if bit != 0 {
			out[i>>3] |= 1 << uint(7-(i&7))
		}
	}
	return out
}

func encodeDataCodewords(data []byte, spec versionSpec) []byte {
	var buf bitBuffer
	countBits := 8
	if spec.version > 9 {
		countBits = 16
	}
	maxBits := spec.dataCodewords * 8

	// Byte mode indicator (0100) + character count + payload bytes.
	buf.append(0b0100, 4)
	buf.append(len(data), countBits)
	for _, b := range data {
		buf.append(int(b), 8)
	}

	// Terminator (up to 4 zero bits).
	terminatorLen := maxBits - len(buf.bits)
	if terminatorLen > 4 {
		terminatorLen = 4
	}
	buf.append(0, terminatorLen)

	// Align to byte boundary with zero bits.
	padZeroBits := (8 - (len(buf.bits) % 8)) % 8
	buf.append(0, padZeroBits)

	// Pad codewords alternating 0xEC and 0x11.
	padToggle := true
	for len(buf.bits) < maxBits {
		if padToggle {
			buf.append(0xec, 8)
		} else {
			buf.append(0x11, 8)
		}
		padToggle = !padToggle
	}

	return buf.toBytes()
}

func buildCodewordStream(dataCodewords []byte, spec versionSpec) []byte {
	var dataBlocks [][]byte
	var eccBlocks [][]byte
	offset := 0
	maxDataBlockLen := 0

	for _, grp := range spec.groups {
		numBlocks, blockDataLen := grp[0], grp[1]
		for b := 0; b < numBlocks; b++ {
			block := dataCodewords[offset : offset+blockDataLen]
			offset += blockDataLen
			dataBlocks = append(dataBlocks, block)
			eccBlocks = append(eccBlocks, rsComputeRemainder(block, spec.ecCodewordsPerBlock))
			if blockDataLen > maxDataBlockLen {
				maxDataBlockLen = blockDataLen
			}
		}
	}

	interleaved := make([]byte, 0, spec.totalCodewords)
	for i := 0; i < maxDataBlockLen; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				interleaved = append(interleaved, blk[i])
			}
		}
	}
	for i := 0; i < spec.ecCodewordsPerBlock; i++ {
		for _, blk := range eccBlocks {
			interleaved = append(interleaved, blk[i])
		}
	}
	return interleaved
}

func computeFormatBits(eccBits, maskPattern int) int {
	data := (eccBits << 3) | maskPattern
	rem := data << 10
	const poly = 0b10100110111 // x^10 + x^8 + x^5 + x^4 + x^2 + x + 1
	for i := 14; i >= 10; i-- {
		if (rem>>uint(i))&1 != 0 {
			rem ^= poly << uint(i-10)
		}
	}
	return ((data << 10) | rem) ^ 0b101010000010010
}

func computeVersionBits(version int) int {
	rem := version << 12
	const poly = 0b1111100100101 // x^12 + x^11 + x^10 + x^9 + x^8 + x^5 + x^2 + 1
	for i := 17; i >= 12; i-- {
		if (rem>>uint(i))&1 != 0 {
			rem ^= poly << uint(i-12)
		}
	}
	return (version << 12) | rem
}

func createMatrix(size int) ([][]bool, [][]bool) {
	modules := make([][]bool, size)
	isFunc := make([][]bool, size)
	for r := 0; r < size; r++ {
		modules[r] = make([]bool, size)
		isFunc[r] = make([]bool, size)
	}
	return modules, isFunc
}

func setFunc(modules, isFunc [][]bool, row, col int, dark bool) {
	modules[row][col] = dark
	isFunc[row][col] = true
}

func placeFinderWithSeparator(modules, isFunc [][]bool, size, top, left int) {
	for dr := -1; dr <= 7; dr++ {
		r := top + dr
		if r < 0 || r >= size {
			continue
		}
		for dc := -1; dc <= 7; dc++ {
			c := left + dc
			if c < 0 || c >= size {
				continue
			}
			inOuter := dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6
			isBorder := dr == 0 || dr == 6 || dc == 0 || dc == 6
			isCenter := dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4
			setFunc(modules, isFunc, r, c, inOuter && (isBorder || isCenter))
		}
	}
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func placeAlignmentPattern(modules, isFunc [][]bool, centerR, centerC int) {
	for dr := -2; dr <= 2; dr++ {
		for dc := -2; dc <= 2; dc++ {
			dist := absInt(dr)
			if dcAbs := absInt(dc); dcAbs > dist {
				dist = dcAbs
			}
			setFunc(modules, isFunc, centerR+dr, centerC+dc, dist != 1)
		}
	}
}

func placeFunctionPatterns(modules, isFunc [][]bool, spec versionSpec) {
	size := spec.size

	// Finder patterns and 1-module white separators.
	placeFinderWithSeparator(modules, isFunc, size, 0, 0)
	placeFinderWithSeparator(modules, isFunc, size, 0, size-7)
	placeFinderWithSeparator(modules, isFunc, size, size-7, 0)

	// Alignment patterns (versions 2-10), skipping overlaps with finder patterns.
	for _, cr := range spec.alignmentCenters {
		for _, cc := range spec.alignmentCenters {
			if isFunc[cr][cc] {
				continue
			}
			placeAlignmentPattern(modules, isFunc, cr, cc)
		}
	}

	// Timing patterns on row 6 and column 6.
	for i := 8; i < size-8; i++ {
		dark := i%2 == 0
		if !isFunc[6][i] {
			setFunc(modules, isFunc, 6, i, dark)
		}
		if !isFunc[i][6] {
			setFunc(modules, isFunc, i, 6, dark)
		}
	}

	// Reserve format info modules (filled after mask selection).
	for i := 0; i <= 8; i++ {
		if !isFunc[8][i] {
			setFunc(modules, isFunc, 8, i, false)
		}
		if !isFunc[i][8] {
			setFunc(modules, isFunc, i, 8, false)
		}
	}
	for i := size - 8; i < size; i++ {
		if !isFunc[8][i] {
			setFunc(modules, isFunc, 8, i, false)
		}
	}
	for i := size - 7; i < size; i++ {
		if !isFunc[i][8] {
			setFunc(modules, isFunc, i, 8, false)
		}
	}

	// Fixed dark module at (4*version + 9, 8) = (size - 8, 8).
	setFunc(modules, isFunc, size-8, 8, true)

	// Version information blocks (versions 7-10, ISO/IEC 18004 Section 7.10).
	if spec.version >= 7 {
		bits := computeVersionBits(spec.version)
		for i := 0; i < 18; i++ {
			dark := (bits>>uint(i))&1 == 1
			a := size - 11 + (i % 3)
			b := i / 3
			setFunc(modules, isFunc, a, b, dark)
			setFunc(modules, isFunc, b, a, dark)
		}
	}
}

func writeFormatInfo(modules, isFunc [][]bool, size, maskPattern int) {
	bits := computeFormatBits(eccFormatBitsM, maskPattern)
	bitAt := func(idx int) bool { return (bits>>uint(idx))&1 == 1 }

	// Copy 1: around top-left finder (MSB=bit 14 at (8,0) .. LSB=bit 0 at (0,8)).
	topLeftCoords := [15][2]int{
		{0, 8}, {1, 8}, {2, 8}, {3, 8}, {4, 8},
		{5, 8}, {7, 8}, {8, 8}, {8, 7}, {8, 5},
		{8, 4}, {8, 3}, {8, 2}, {8, 1}, {8, 0},
	}
	for i := 0; i < 15; i++ {
		rc := topLeftCoords[i]
		setFunc(modules, isFunc, rc[0], rc[1], bitAt(i))
	}

	// Copy 2: bottom-left vertical and top-right horizontal.
	for i := 0; i < 8; i++ {
		setFunc(modules, isFunc, 8, size-1-i, bitAt(i))
	}
	for i := 8; i < 15; i++ {
		setFunc(modules, isFunc, size-15+i, 8, bitAt(i))
	}
}

func placeDataBits(modules, isFunc [][]bool, codewords []byte, remainderBits int) error {
	size := len(modules)
	totalBits := len(codewords)*8 + remainderBits
	bitIndex := 0
	upward := true

	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			row := vert
			if upward {
				row = size - 1 - vert
			}
			for j := 0; j < 2; j++ {
				col := right - j
				if isFunc[row][col] {
					continue
				}
				dark := false
				if bitIndex < len(codewords)*8 {
					cw := codewords[bitIndex>>3]
					dark = (cw>>uint(7-(bitIndex&7)))&1 == 1
				}
				modules[row][col] = dark
				bitIndex++
			}
		}
		upward = !upward
	}

	if bitIndex != totalBits {
		return fmt.Errorf("QR matrix bit capacity mismatch: placed %d, expected %d", bitIndex, totalBits)
	}
	return nil
}

func shouldMask(maskPattern, row, col int) bool {
	switch maskPattern {
	case 0:
		return (row+col)%2 == 0
	case 1:
		return row%2 == 0
	case 2:
		return col%3 == 0
	case 3:
		return (row+col)%3 == 0
	case 4:
		return ((row/2)+(col/3))%2 == 0
	case 5:
		return ((row*col)%2)+((row*col)%3) == 0
	case 6:
		return (((row*col)%2)+((row*col)%3))%2 == 0
	case 7:
		return (((row+col)%2)+((row*col)%3))%2 == 0
	default:
		panic(fmt.Sprintf("invalid QR mask pattern: %d", maskPattern))
	}
}

func applyMask(base, isFunc [][]bool, maskPattern int) [][]bool {
	size := len(base)
	masked := make([][]bool, size)
	for r := 0; r < size; r++ {
		row := make([]bool, size)
		for c := 0; c < size; c++ {
			if !isFunc[r][c] && shouldMask(maskPattern, r, c) {
				row[c] = !base[r][c]
			} else {
				row[c] = base[r][c]
			}
		}
		masked[r] = row
	}
	return masked
}

func scoreLineRule1And3(line []bool) int {
	penalty := 0
	n := len(line)

	// Rule 1: 5+ consecutive modules of the same color.
	runColor := line[0]
	runLen := 1
	for i := 1; i < n; i++ {
		if line[i] == runColor {
			runLen++
		} else {
			if runLen >= 5 {
				penalty += 3 + (runLen - 5)
			}
			runColor = line[i]
			runLen = 1
		}
	}
	if runLen >= 5 {
		penalty += 3 + (runLen - 5)
	}

	// Rule 3: 1:1:3:1:1 finder-like ratio preceded or followed by 4 light modules.
	for i := 0; i <= n-11; i++ {
		a := line[i] &&
			!line[i+1] &&
			line[i+2] &&
			line[i+3] &&
			line[i+4] &&
			!line[i+5] &&
			line[i+6] &&
			!line[i+7] &&
			!line[i+8] &&
			!line[i+9] &&
			!line[i+10]
		b := !line[i] &&
			!line[i+1] &&
			!line[i+2] &&
			!line[i+3] &&
			line[i+4] &&
			!line[i+5] &&
			line[i+6] &&
			line[i+7] &&
			line[i+8] &&
			!line[i+9] &&
			line[i+10]
		if a || b {
			penalty += 40
		}
	}
	return penalty
}

func computePenalty(modules [][]bool) int {
	size := len(modules)
	penalty := 0

	colBuf := make([]bool, size)
	for r := 0; r < size; r++ {
		penalty += scoreLineRule1And3(modules[r])
	}
	for c := 0; c < size; c++ {
		for r := 0; r < size; r++ {
			colBuf[r] = modules[r][c]
		}
		penalty += scoreLineRule1And3(colBuf)
	}

	// Rule 2: 2x2 blocks of identical color.
	for r := 0; r < size-1; r++ {
		for c := 0; c < size-1; c++ {
			v := modules[r][c]
			if v == modules[r][c+1] && v == modules[r+1][c] && v == modules[r+1][c+1] {
				penalty += 3
			}
		}
	}

	// Rule 4: proportion of dark modules relative to 50%.
	darkCount := 0
	total := size * size
	for r := 0; r < size; r++ {
		for c := 0; c < size; c++ {
			if modules[r][c] {
				darkCount++
			}
		}
	}
	k := absInt(darkCount*20-total*10) / total
	penalty += k * 10
	return penalty
}

// EncodeMatrix encodes text as an ISO/IEC 18004 QR Code (Byte mode, ECC Level M, Versions 1-10).
// The returned slice is indexed as [row][col], where true denotes a dark module.
func EncodeMatrix(text string) ([][]bool, error) {
	data := []byte(text)
	spec, err := selectVersion(len(data))
	if err != nil {
		return nil, err
	}
	dataCodewords := encodeDataCodewords(data, spec)
	stream := buildCodewordStream(dataCodewords, spec)

	base, isFunc := createMatrix(spec.size)
	placeFunctionPatterns(base, isFunc, spec)
	if err := placeDataBits(base, isFunc, stream, spec.remainderBits); err != nil {
		return nil, err
	}

	bestPenalty := int(^uint(0) >> 1)
	bestModules := base

	for mask := 0; mask < 8; mask++ {
		candidate := applyMask(base, isFunc, mask)
		writeFormatInfo(candidate, isFunc, spec.size, mask)
		penalty := computePenalty(candidate)
		if penalty < bestPenalty {
			bestPenalty = penalty
			bestModules = candidate
		}
	}

	return bestModules, nil
}

// RenderANSI renders text as a compact half-block QR Code with a 2-module light quiet zone.
// When ansiColor is true, each line is wrapped in \x1b[30;107m...\x1b[0m (black on bright white)
// so it stays scannable on both dark and light terminal themes.
func RenderANSI(text, indent, lineEnd string, ansiColor bool) (string, error) {
	modules, err := EncodeMatrix(text)
	if err != nil {
		return "", err
	}
	size := len(modules)
	padded := size + ansiQuietZone*2

	darkAt := func(r, c int) bool {
		mr := r - ansiQuietZone
		mc := c - ansiQuietZone
		if mr < 0 || mr >= size || mc < 0 || mc >= size {
			return false
		}
		return modules[mr][mc]
	}

	var b strings.Builder
	for r := 0; r < padded; r += 2 {
		b.WriteString(indent)
		if ansiColor {
			b.WriteString("\x1b[30;107m")
		}
		for c := 0; c < padded; c++ {
			top := darkAt(r, c)
			bot := darkAt(r+1, c)
			switch {
			case top && bot:
				b.WriteRune('█')
			case top && !bot:
				b.WriteRune('▀')
			case !top && bot:
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		if ansiColor {
			b.WriteString("\x1b[0m")
		}
		b.WriteString(lineEnd)
	}
	return b.String(), nil
}
