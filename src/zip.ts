import { deflateRawSync, inflateRawSync } from 'node:zlib';

export interface ZipEntry {
  name: string;
  data: Buffer;
  compressionMethod?: 0 | 8;
}

const SIG_LOCAL_FILE_HEADER = 0x04034b50;
const SIG_CENTRAL_DIR_HEADER = 0x02014b50;
const SIG_END_OF_CENTRAL_DIR = 0x06054b50;

const MAX_ENTRIES = 2000;
const MAX_ENTRY_BYTES = 25 * 1024 * 1024;
const MAX_TOTAL_BYTES = 100 * 1024 * 1024;
const MAX_EOCD_SCAN = 65_557; // 22-byte header + 65,535-byte comment

const ALREADY_COMPRESSED_EXT_RE = /\.(?:png|jpe?g|gif|webp|zip|gz|docx|xlsx|pptx|pdf)$/i;

const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let bit = 0; bit < 8; bit += 1) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

export function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function findEocdOffset(buffer: Buffer): number {
  if (buffer.length < 22) {
    throw new Error('Invalid ZIP archive: file is too small.');
  }
  const minOffset = Math.max(0, buffer.length - MAX_EOCD_SCAN);
  for (let pos = buffer.length - 22; pos >= minOffset; pos -= 1) {
    if (buffer.readUInt32LE(pos) === SIG_END_OF_CENTRAL_DIR) {
      return pos;
    }
  }
  throw new Error('Invalid ZIP archive: end of central directory not found.');
}

export function readZip(buffer: Buffer): ZipEntry[] {
  const eocdOffset = findEocdOffset(buffer);
  const totalEntries = buffer.readUInt16LE(eocdOffset + 10);
  const cdSize = buffer.readUInt32LE(eocdOffset + 12);
  const cdOffset = buffer.readUInt32LE(eocdOffset + 16);

  if (totalEntries > MAX_ENTRIES) {
    throw new Error(`ZIP archive exceeds maximum entry count (${MAX_ENTRIES}).`);
  }
  if (cdOffset + cdSize > buffer.length) {
    throw new Error('Invalid ZIP archive: central directory exceeds buffer bounds.');
  }

  const entries: ZipEntry[] = [];
  let cursor = cdOffset;
  let totalUncompressed = 0;

  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > buffer.length || buffer.readUInt32LE(cursor) !== SIG_CENTRAL_DIR_HEADER) {
      throw new Error('Invalid ZIP archive: malformed central directory header.');
    }

    const compressionMethod = buffer.readUInt16LE(cursor + 10);
    const expectedCrc = buffer.readUInt32LE(cursor + 16);
    const compressedSize = buffer.readUInt32LE(cursor + 20);
    const uncompressedSize = buffer.readUInt32LE(cursor + 24);
    const fileNameLen = buffer.readUInt16LE(cursor + 28);
    const extraLen = buffer.readUInt16LE(cursor + 30);
    const commentLen = buffer.readUInt16LE(cursor + 32);
    const localHeaderOffset = buffer.readUInt32LE(cursor + 42);

    const nameStart = cursor + 46;
    const nameEnd = nameStart + fileNameLen;
    if (nameEnd > buffer.length) {
      throw new Error('Invalid ZIP archive: entry filename exceeds buffer bounds.');
    }
    const name = buffer.subarray(nameStart, nameEnd).toString('utf8');
    cursor = nameEnd + extraLen + commentLen;

    if (uncompressedSize > MAX_ENTRY_BYTES) {
      throw new Error(`ZIP entry "${name}" exceeds max uncompressed size (${MAX_ENTRY_BYTES} bytes).`);
    }
    if (localHeaderOffset + 30 > buffer.length || buffer.readUInt32LE(localHeaderOffset) !== SIG_LOCAL_FILE_HEADER) {
      throw new Error(`Invalid ZIP archive: malformed local header for "${name}".`);
    }

    const localNameLen = buffer.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = buffer.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    // Always slice using Central Directory compressedSize to handle Word/macOS data-descriptor ZIPs.
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buffer.length) {
      throw new Error(`Invalid ZIP archive: data out of bounds for "${name}".`);
    }

    const rawSlice = buffer.subarray(dataStart, dataEnd);
    let data: Buffer;
    if (compressionMethod === 0) {
      data = Buffer.from(rawSlice);
    } else if (compressionMethod === 8) {
      data = inflateRawSync(rawSlice, { maxOutputLength: MAX_ENTRY_BYTES });
    } else {
      throw new Error(`Unsupported ZIP compression method ${compressionMethod} for "${name}".`);
    }

    totalUncompressed += data.length;
    if (totalUncompressed > MAX_TOTAL_BYTES) {
      throw new Error(`ZIP archive exceeds max total uncompressed size (${MAX_TOTAL_BYTES} bytes).`);
    }

    const actualCrc = crc32(data);
    if (actualCrc !== expectedCrc) {
      throw new Error(
        `ZIP CRC-32 mismatch for "${name}": expected 0x${expectedCrc.toString(16)}, got 0x${actualCrc.toString(16)}.`,
      );
    }

    entries.push({
      name,
      data,
      compressionMethod: compressionMethod === 0 ? 0 : 8,
    });
  }

  return entries;
}

export function writeZip(entries: ZipEntry[]): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const uncompressed = entry.data;
    const entryCrc = crc32(uncompressed);

    const requestedMethod = entry.compressionMethod;
    const shouldStore =
      requestedMethod === 0 ||
      (requestedMethod === undefined &&
        (uncompressed.length < 64 || ALREADY_COMPRESSED_EXT_RE.test(entry.name)));

    const method: 0 | 8 = shouldStore ? 0 : 8;
    const payload = method === 0 ? uncompressed : deflateRawSync(uncompressed);

    // Local File Header (30 bytes + filename)
    const lfh = Buffer.alloc(30 + nameBuf.length);
    lfh.writeUInt32LE(SIG_LOCAL_FILE_HEADER, 0);
    lfh.writeUInt16LE(20, 4); // version needed to extract (2.0)
    lfh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(0, 10); // mod time
    lfh.writeUInt16LE(0x5421, 12); // mod date (2022-01-01)
    lfh.writeUInt32LE(entryCrc, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(uncompressed.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra len
    nameBuf.copy(lfh, 30);

    localParts.push(lfh, payload);

    // Central Directory Header (46 bytes + filename)
    const cdh = Buffer.alloc(46 + nameBuf.length);
    cdh.writeUInt32LE(SIG_CENTRAL_DIR_HEADER, 0);
    cdh.writeUInt16LE(20, 4); // version made by
    cdh.writeUInt16LE(20, 6); // version needed to extract
    cdh.writeUInt16LE(0x0800, 8); // UTF-8 filename flag
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12); // mod time
    cdh.writeUInt16LE(0x5421, 14); // mod date
    cdh.writeUInt32LE(entryCrc, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(uncompressed.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra len
    cdh.writeUInt16LE(0, 32); // comment len
    cdh.writeUInt16LE(0, 34); // disk number start
    cdh.writeUInt16LE(0, 36); // internal file attrs
    cdh.writeUInt32LE(0, 38); // external file attrs
    cdh.writeUInt32LE(offset, 42);
    nameBuf.copy(cdh, 46);

    cdParts.push(cdh);
    offset += lfh.length + payload.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(SIG_END_OF_CENTRAL_DIR, 0);
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // disk with CD
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment len

  return Buffer.concat([...localParts, cdBuf, eocd]);
}
