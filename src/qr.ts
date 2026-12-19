/**
 * Pure TypeScript, zero-dependency ISO/IEC 18004 QR Code encoder.
 *
 * Supports Byte mode, Error Correction Level M, Versions 1-10 (up to 213 bytes).
 * Renders crisp inline SVG with a 4-module quiet zone and accessible labels.
 */

interface VersionSpec {
  version: number;
  size: number;
  totalCodewords: number;
  dataCodewords: number;
  ecCodewordsPerBlock: number;
  /** Group counts: [numBlocks, dataCodewordsPerBlock]. */
  groups: ReadonlyArray<readonly [number, number]>;
  alignmentCenters: ReadonlyArray<number>;
  remainderBits: number;
}

// ISO/IEC 18004 Table 9 (ECC Level M) & Annex E Table E.1 (alignment centers).
const VERSION_SPECS: ReadonlyArray<VersionSpec> = [
  {
    version: 1,
    size: 21,
    totalCodewords: 26,
    dataCodewords: 16,
    ecCodewordsPerBlock: 10,
    groups: [[1, 16]],
    alignmentCenters: [],
    remainderBits: 0,
  },
  {
    version: 2,
    size: 25,
    totalCodewords: 44,
    dataCodewords: 28,
    ecCodewordsPerBlock: 16,
    groups: [[1, 28]],
    alignmentCenters: [6, 18],
    remainderBits: 7,
  },
  {
    version: 3,
    size: 29,
    totalCodewords: 70,
    dataCodewords: 44,
    ecCodewordsPerBlock: 26,
    groups: [[1, 44]],
    alignmentCenters: [6, 22],
    remainderBits: 7,
  },
  {
    version: 4,
    size: 33,
    totalCodewords: 100,
    dataCodewords: 64,
    ecCodewordsPerBlock: 18,
    groups: [[2, 32]],
    alignmentCenters: [6, 26],
    remainderBits: 7,
  },
  {
    version: 5,
    size: 37,
    totalCodewords: 134,
    dataCodewords: 86,
    ecCodewordsPerBlock: 24,
    groups: [[2, 43]],
    alignmentCenters: [6, 30],
    remainderBits: 7,
  },
  {
    version: 6,
    size: 41,
    totalCodewords: 172,
    dataCodewords: 108,
    ecCodewordsPerBlock: 16,
    groups: [[4, 27]],
    alignmentCenters: [6, 34],
    remainderBits: 7,
  },
  {
    version: 7,
    size: 45,
    totalCodewords: 196,
    dataCodewords: 124,
    ecCodewordsPerBlock: 18,
    groups: [[4, 31]],
    alignmentCenters: [6, 22, 38],
    remainderBits: 0,
  },
  {
    version: 8,
    size: 49,
    totalCodewords: 242,
    dataCodewords: 154,
    ecCodewordsPerBlock: 22,
    groups: [
      [2, 38],
      [2, 39],
    ],
    alignmentCenters: [6, 24, 42],
    remainderBits: 0,
  },
  {
    version: 9,
    size: 53,
    totalCodewords: 292,
    dataCodewords: 182,
    ecCodewordsPerBlock: 22,
    groups: [
      [3, 36],
      [2, 37],
    ],
    alignmentCenters: [6, 26, 46],
    remainderBits: 0,
  },
  {
    version: 10,
    size: 57,
    totalCodewords: 346,
    dataCodewords: 216,
    ecCodewordsPerBlock: 26,
    groups: [
      [4, 43],
      [1, 44],
    ],
    alignmentCenters: [6, 28, 50],
    remainderBits: 0,
  },
];

// ECC Level M format indicator bits (ISO/IEC 18004 Table 12: L=01, M=00, Q=11, H=10).
const ECC_FORMAT_BITS_M = 0b00;
const QUIET_ZONE = 4;

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsComputeRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function selectVersion(byteLength: number): VersionSpec {
  for (const spec of VERSION_SPECS) {
    const countBits = spec.version <= 9 ? 8 : 16;
    const totalBitsNeeded = 4 + countBits + byteLength * 8;
    if (totalBitsNeeded <= spec.dataCodewords * 8) {
      return spec;
    }
  }
  throw new RangeError(
    `QR input length (${byteLength} bytes) exceeds Version 10 ECC-M capacity (213 bytes).`
  );
}

class BitBuffer {
  private bits: number[] = [];

  append(value: number, length: number): void {
    for (let i = length - 1; i >= 0; i--) {
      this.bits.push((value >>> i) & 1);
    }
  }

  get length(): number {
    return this.bits.length;
  }

  toBytes(): Uint8Array {
    const byteCount = Math.ceil(this.bits.length / 8);
    const out = new Uint8Array(byteCount);
    for (let i = 0; i < this.bits.length; i++) {
      if (this.bits[i]) {
        out[i >>> 3] |= 1 << (7 - (i & 7));
      }
    }
    return out;
  }
}

function encodeDataCodewords(bytes: Uint8Array, spec: VersionSpec): Uint8Array {
  const buf = new BitBuffer();
  const countBits = spec.version <= 9 ? 8 : 16;
  const maxBits = spec.dataCodewords * 8;

  // Byte mode indicator (0100) + character count + payload bytes.
  buf.append(0b0100, 4);
  buf.append(bytes.length, countBits);
  for (let i = 0; i < bytes.length; i++) {
    buf.append(bytes[i], 8);
  }

  // Terminator (up to 4 zero bits).
  const terminatorLen = Math.min(4, maxBits - buf.length);
  buf.append(0, terminatorLen);

  // Align to byte boundary with zero bits.
  const padZeroBits = (8 - (buf.length % 8)) % 8;
  buf.append(0, padZeroBits);

  // Pad codewords alternating 0xEC and 0x11.
  let padToggle = true;
  while (buf.length < maxBits) {
    buf.append(padToggle ? 0xec : 0x11, 8);
    padToggle = !padToggle;
  }

  return buf.toBytes();
}

function buildCodewordStream(dataCodewords: Uint8Array, spec: VersionSpec): number[] {
  const dataBlocks: Uint8Array[] = [];
  const eccBlocks: Uint8Array[] = [];
  let offset = 0;
  let maxDataBlockLen = 0;

  for (const [numBlocks, blockDataLen] of spec.groups) {
    for (let b = 0; b < numBlocks; b++) {
      const block = dataCodewords.slice(offset, offset + blockDataLen);
      offset += blockDataLen;
      dataBlocks.push(block);
      eccBlocks.push(rsComputeRemainder(block, spec.ecCodewordsPerBlock));
      if (blockDataLen > maxDataBlockLen) {
        maxDataBlockLen = blockDataLen;
      }
    }
  }

  const interleaved: number[] = [];

  // Interleave data codewords across all blocks.
  for (let i = 0; i < maxDataBlockLen; i++) {
    for (let b = 0; b < dataBlocks.length; b++) {
      if (i < dataBlocks[b].length) {
        interleaved.push(dataBlocks[b][i]);
      }
    }
  }

  // Interleave ECC codewords across all blocks.
  for (let i = 0; i < spec.ecCodewordsPerBlock; i++) {
    for (let b = 0; b < eccBlocks.length; b++) {
      interleaved.push(eccBlocks[b][i]);
    }
  }

  return interleaved;
}

function computeFormatBits(eccBits: number, maskPattern: number): number {
  const data = (eccBits << 3) | maskPattern;
  let rem = data << 10;
  const poly = 0b10100110111; // x^10 + x^8 + x^5 + x^4 + x^2 + x + 1
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) {
      rem ^= poly << (i - 10);
    }
  }
  return ((data << 10) | rem) ^ 0b101010000010010;
}

function computeVersionBits(version: number): number {
  let rem = version << 12;
  const poly = 0b1111100100101; // x^12 + x^11 + x^10 + x^9 + x^8 + x^5 + x^2 + 1
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) {
      rem ^= poly << (i - 12);
    }
  }
  return (version << 12) | rem;
}

function createMatrix(size: number): { modules: boolean[][]; isFunc: boolean[][] } {
  const modules: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFunc: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  return { modules, isFunc };
}

function setFunc(
  modules: boolean[][],
  isFunc: boolean[][],
  row: number,
  col: number,
  dark: boolean
): void {
  modules[row][col] = dark;
  isFunc[row][col] = true;
}

function placeFinderWithSeparator(
  modules: boolean[][],
  isFunc: boolean[][],
  size: number,
  top: number,
  left: number
): void {
  for (let dr = -1; dr <= 7; dr++) {
    const r = top + dr;
    if (r < 0 || r >= size) continue;
    for (let dc = -1; dc <= 7; dc++) {
      const c = left + dc;
      if (c < 0 || c >= size) continue;
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      setFunc(modules, isFunc, r, c, inOuter && (isBorder || isCenter));
    }
  }
}

function placeAlignmentPattern(
  modules: boolean[][],
  isFunc: boolean[][],
  centerR: number,
  centerC: number
): void {
  for (let dr = -2; dr <= 2; dr++) {
    for (let dc = -2; dc <= 2; dc++) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      setFunc(modules, isFunc, centerR + dr, centerC + dc, dist !== 1);
    }
  }
}

function placeFunctionPatterns(
  modules: boolean[][],
  isFunc: boolean[][],
  spec: VersionSpec
): void {
  const { size, alignmentCenters, version } = spec;

  // Finder patterns and 1-module white separators.
  placeFinderWithSeparator(modules, isFunc, size, 0, 0);
  placeFinderWithSeparator(modules, isFunc, size, 0, size - 7);
  placeFinderWithSeparator(modules, isFunc, size, size - 7, 0);

  // Alignment patterns (versions 2-10), skipping overlaps with finder patterns.
  for (const cr of alignmentCenters) {
    for (const cc of alignmentCenters) {
      if (isFunc[cr][cc]) continue;
      placeAlignmentPattern(modules, isFunc, cr, cc);
    }
  }

  // Timing patterns on row 6 and column 6 (skip cells already set by finders/alignment).
  for (let i = 8; i < size - 8; i++) {
    const dark = i % 2 === 0;
    if (!isFunc[6][i]) setFunc(modules, isFunc, 6, i, dark);
    if (!isFunc[i][6]) setFunc(modules, isFunc, i, 6, dark);
  }

  // Reserve format info modules (filled after mask selection).
  for (let i = 0; i <= 8; i++) {
    if (!isFunc[8][i]) setFunc(modules, isFunc, 8, i, false);
    if (!isFunc[i][8]) setFunc(modules, isFunc, i, 8, false);
  }
  for (let i = size - 8; i < size; i++) {
    if (!isFunc[8][i]) setFunc(modules, isFunc, 8, i, false);
  }
  for (let i = size - 7; i < size; i++) {
    if (!isFunc[i][8]) setFunc(modules, isFunc, i, 8, false);
  }

  // Fixed dark module at (4*version + 9, 8) = (size - 8, 8).
  setFunc(modules, isFunc, size - 8, 8, true);

  // Version information blocks (versions 7-10, ISO/IEC 18004 Section 7.10).
  if (version >= 7) {
    const bits = computeVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(modules, isFunc, a, b, dark);
      setFunc(modules, isFunc, b, a, dark);
    }
  }
}

function writeFormatInfo(
  modules: boolean[][],
  isFunc: boolean[][],
  size: number,
  maskPattern: number
): void {
  const bits = computeFormatBits(ECC_FORMAT_BITS_M, maskPattern);
  const bitAt = (index: number): boolean => ((bits >>> index) & 1) === 1;

  // Copy 1: around top-left finder (MSB=bit 14 at (8,0) .. LSB=bit 0 at (0,8)).
  const topLeftCoords: ReadonlyArray<readonly [number, number]> = [
    [0, 8],
    [1, 8],
    [2, 8],
    [3, 8],
    [4, 8],
    [5, 8],
    [7, 8],
    [8, 8],
    [8, 7],
    [8, 5],
    [8, 4],
    [8, 3],
    [8, 2],
    [8, 1],
    [8, 0],
  ];
  for (let i = 0; i < 15; i++) {
    const [r, c] = topLeftCoords[i];
    setFunc(modules, isFunc, r, c, bitAt(i));
  }

  // Copy 2: bottom-left vertical (bit 14 at (N-1,8) .. bit 8 at (N-7,8))
  // and top-right horizontal (bit 7 at (8,N-8) .. bit 0 at (8,N-1)).
  for (let i = 0; i < 8; i++) {
    setFunc(modules, isFunc, 8, size - 1 - i, bitAt(i));
  }
  for (let i = 8; i < 15; i++) {
    setFunc(modules, isFunc, size - 15 + i, 8, bitAt(i));
  }
}

function placeDataBits(
  modules: boolean[][],
  isFunc: boolean[][],
  codewords: ReadonlyArray<number>,
  remainderBits: number
): void {
  const size = modules.length;
  const totalBits = codewords.length * 8 + remainderBits;
  let bitIndex = 0;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) {
      right = 5;
    }
    for (let vert = 0; vert < size; vert++) {
      const row = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const col = right - j;
        if (isFunc[row][col]) continue;
        let dark = false;
        if (bitIndex < codewords.length * 8) {
          const cw = codewords[bitIndex >>> 3];
          dark = ((cw >>> (7 - (bitIndex & 7))) & 1) === 1;
        }
        modules[row][col] = dark;
        bitIndex++;
      }
    }
    upward = !upward;
  }

  if (bitIndex !== totalBits) {
    throw new Error(`QR matrix bit capacity mismatch: placed ${bitIndex}, expected ${totalBits}`);
  }
}

function shouldMask(maskPattern: number, row: number, col: number): boolean {
  switch (maskPattern) {
    case 0:
      return (row + col) % 2 === 0;
    case 1:
      return row % 2 === 0;
    case 2:
      return col % 3 === 0;
    case 3:
      return (row + col) % 3 === 0;
    case 4:
      return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
    case 5:
      return ((row * col) % 2) + ((row * col) % 3) === 0;
    case 6:
      return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
    case 7:
      return (((row + col) % 2) + ((row * col) % 3)) % 2 === 0;
    default:
      throw new RangeError(`Invalid QR mask pattern: ${maskPattern}`);
  }
}

function applyMask(
  base: boolean[][],
  isFunc: boolean[][],
  maskPattern: number
): boolean[][] {
  const size = base.length;
  const masked: boolean[][] = Array.from({ length: size }, (_, r) => {
    const row = new Array<boolean>(size);
    for (let c = 0; c < size; c++) {
      row[c] = !isFunc[r][c] && shouldMask(maskPattern, r, c) ? !base[r][c] : base[r][c];
    }
    return row;
  });
  return masked;
}

function scoreLineRule1And3(line: ReadonlyArray<boolean>): number {
  let penalty = 0;
  const n = line.length;

  // Rule 1: 5+ consecutive modules of the same color.
  let runColor = line[0];
  let runLen = 1;
  for (let i = 1; i < n; i++) {
    if (line[i] === runColor) {
      runLen++;
    } else {
      if (runLen >= 5) {
        penalty += 3 + (runLen - 5);
      }
      runColor = line[i];
      runLen = 1;
    }
  }
  if (runLen >= 5) {
    penalty += 3 + (runLen - 5);
  }

  // Rule 3: 1:1:3:1:1 finder-like ratio preceded or followed by 4 light modules.
  for (let i = 0; i <= n - 11; i++) {
    const a =
      line[i] &&
      !line[i + 1] &&
      line[i + 2] &&
      line[i + 3] &&
      line[i + 4] &&
      !line[i + 5] &&
      line[i + 6] &&
      !line[i + 7] &&
      !line[i + 8] &&
      !line[i + 9] &&
      !line[i + 10];
    const b =
      !line[i] &&
      !line[i + 1] &&
      !line[i + 2] &&
      !line[i + 3] &&
      line[i + 4] &&
      !line[i + 5] &&
      line[i + 6] &&
      line[i + 7] &&
      line[i + 8] &&
      !line[i + 9] &&
      line[i + 10];
    if (a || b) {
      penalty += 40;
    }
  }

  return penalty;
}

function computePenalty(modules: ReadonlyArray<ReadonlyArray<boolean>>): number {
  const size = modules.length;
  let penalty = 0;

  // Rules 1 & 3 on rows and columns.
  const colBuf = new Array<boolean>(size);
  for (let r = 0; r < size; r++) {
    penalty += scoreLineRule1And3(modules[r]);
  }
  for (let c = 0; c < size; c++) {
    for (let r = 0; r < size; r++) {
      colBuf[r] = modules[r][c];
    }
    penalty += scoreLineRule1And3(colBuf);
  }

  // Rule 2: 2x2 blocks of identical color.
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = modules[r][c];
      if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
        penalty += 3;
      }
    }
  }

  // Rule 4: proportion of dark modules relative to 50%.
  let darkCount = 0;
  const total = size * size;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c]) darkCount++;
    }
  }
  const k = Math.floor(Math.abs(darkCount * 20 - total * 10) / total);
  penalty += k * 10;

  return penalty;
}

function encodeQrMatrix(text: string): { modules: boolean[][]; size: number; version: number; mask: number } {
  const bytes = new TextEncoder().encode(text);
  const spec = selectVersion(bytes.length);
  const dataCodewords = encodeDataCodewords(bytes, spec);
  const stream = buildCodewordStream(dataCodewords, spec);

  const { modules: base, isFunc } = createMatrix(spec.size);
  placeFunctionPatterns(base, isFunc, spec);
  placeDataBits(base, isFunc, stream, spec.remainderBits);

  let bestMask = 0;
  let bestPenalty = Infinity;
  let bestModules: boolean[][] = base;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = applyMask(base, isFunc, mask);
    writeFormatInfo(candidate, isFunc, spec.size, mask);
    const penalty = computePenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMask = mask;
      bestModules = candidate;
    }
  }

  return { modules: bestModules, size: spec.size, version: spec.version, mask: bestMask };
}

/**
 * Encodes `text` as an ISO/IEC 18004 QR Code (Byte mode, ECC Level M, v1-v10)
 * and returns a crisp, accessible inline SVG string with a 4-module quiet zone.
 */
export function renderQrSvg(text: string): string {
  const { modules, size } = encodeQrMatrix(text);
  const viewSize = size + QUIET_ZONE * 2;
  const pathParts: string[] = [];

  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (!modules[r][c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < size && modules[r][c]) {
        c++;
      }
      const runLen = c - start;
      const x = start + QUIET_ZONE;
      const y = r + QUIET_ZONE;
      pathParts.push(`M${x} ${y}h${runLen}v1h-${runLen}z`);
    }
  }

  const d = pathParts.join("");
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${viewSize} ${viewSize}" ` +
    `role="img" aria-label="QR code for authenticator app setup" shape-rendering="crispEdges">` +
    `<rect width="${viewSize}" height="${viewSize}" fill="#ffffff"/>` +
    `<path fill="#000000" d="${d}"/>` +
    `</svg>`
  );
}
