import fs from "node:fs";
import path from "node:path";
import { Inflate } from "fflate";

export const MAX_ARCHIVE_BYTES = 250 * 1024 * 1024;
export const MAX_ARCHIVE_ENTRIES = 20_000;
export const MAX_ARCHIVE_UNCOMPRESSED_BYTES = 250 * 1024 * 1024;
export const MAX_ARCHIVE_COMPRESSION_RATIO = 1_000;
const INFLATE_INPUT_CHUNK_BYTES = 1024;

export type SkillArchiveErrorCode =
  | "archive-invalid"
  | "archive-too-large"
  | "archive-too-many-files"
  | "archive-compression-ratio"
  | "archive-entry-forbidden";

export class SkillArchiveError extends Error {
  constructor(readonly code: SkillArchiveErrorCode, message: string, readonly entryPath?: string) {
    super(message);
    this.name = "SkillArchiveError";
  }
}

export type SkillArchiveEntry = {
  name: string;
  logicalPath: string;
  compressedSize: number;
  uncompressedSize: number;
  directory: boolean;
};

export type SkillArchive = {
  sourcePath: string;
  entries: SkillArchiveEntry[];
  totalCompressedBytes: number;
  totalUncompressedBytes: number;
};

export type ExtractZipArchiveOptions = {
  maxUncompressedBytes?: number;
  maxCompressionRatio?: number;
};

type InternalZipEntryMeta = {
  method: number;
  localHeaderOffset: number;
};

type CachedArchiveSource = {
  bytes: Buffer;
  entryMeta: Map<string, InternalZipEntryMeta>;
};

const archiveSourceCache = new WeakMap<SkillArchive, CachedArchiveSource>();

/** Parse and validate ZIP metadata before decompression is allowed. */
export function inspectZipArchive(sourcePath: string): SkillArchive {
  const absolutePath = path.resolve(sourcePath);
  let stat: fs.Stats;
  try { stat = fs.statSync(absolutePath); }
  catch (error) { throw new SkillArchiveError("archive-invalid", error instanceof Error ? error.message : String(error)); }
  if (!stat.isFile()) throw new SkillArchiveError("archive-invalid", `ZIP 路径不是普通文件：${absolutePath}`);
  if (stat.size > MAX_ARCHIVE_BYTES) throw new SkillArchiveError("archive-too-large", `ZIP 压缩包超过 ${MAX_ARCHIVE_BYTES} 字节。`);

  let bytes: Buffer;
  try { bytes = fs.readFileSync(absolutePath); }
  catch (error) { throw new SkillArchiveError("archive-invalid", error instanceof Error ? error.message : String(error)); }
  if (bytes.byteLength > MAX_ARCHIVE_BYTES) throw new SkillArchiveError("archive-too-large", `ZIP 压缩包超过 ${MAX_ARCHIVE_BYTES} 字节。`);

  const eocd = findEndOfCentralDirectory(bytes);
  if (eocd < 0) throw new SkillArchiveError("archive-invalid", "ZIP 缺少 End of Central Directory。");
  if (readUInt16(bytes, eocd + 4) !== 0 || readUInt16(bytes, eocd + 6) !== 0) {
    throw new SkillArchiveError("archive-invalid", "不支持多磁盘 ZIP。");
  }
  const entryCount = readUInt16(bytes, eocd + 10);
  const centralSize = readUInt32(bytes, eocd + 12);
  const centralOffset = readUInt32(bytes, eocd + 16);
  if (entryCount === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff) {
    throw new SkillArchiveError("archive-invalid", "不支持 ZIP64 压缩包。");
  }
  if (entryCount > MAX_ARCHIVE_ENTRIES || centralOffset + centralSize > bytes.length) {
    throw new SkillArchiveError("archive-too-many-files", `ZIP 条目数量超过 ${MAX_ARCHIVE_ENTRIES} 或目录边界无效。`);
  }

  const entries: SkillArchiveEntry[] = [];
  const entryMeta = new Map<string, InternalZipEntryMeta>();
  const names = new Set<string>();
  let cursor = centralOffset;
  let totalCompressedBytes = 0;
  let totalUncompressedBytes = 0;
  for (let index = 0; index < entryCount; index++) {
    if (cursor + 46 > bytes.length || readUInt32(bytes, cursor) !== 0x02014b50) {
      throw new SkillArchiveError("archive-invalid", `ZIP central directory 在第 ${index + 1} 项损坏。`);
    }
    const flags = readUInt16(bytes, cursor + 8);
    const method = readUInt16(bytes, cursor + 10);
    const compressedSize = readUInt32(bytes, cursor + 20);
    const uncompressedSize = readUInt32(bytes, cursor + 24);
    const nameLength = readUInt16(bytes, cursor + 28);
    const extraLength = readUInt16(bytes, cursor + 30);
    const commentLength = readUInt16(bytes, cursor + 32);
    const externalAttributes = readUInt32(bytes, cursor + 38);
    const localHeaderOffset = readUInt32(bytes, cursor + 42);
    const end = cursor + 46 + nameLength + extraLength + commentLength;
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      throw new SkillArchiveError("archive-invalid", "不支持 ZIP64 压缩包。");
    }
    if (end > bytes.length || localHeaderOffset >= bytes.length) throw new SkillArchiveError("archive-invalid", "ZIP central directory 边界无效。");

    const name = decodeZipName(bytes.subarray(cursor + 46, cursor + 46 + nameLength), flags);
    const logicalPath = normaliseArchivePath(name);
    if (!logicalPath || !isSafeArchivePath(logicalPath) || names.has(logicalPath)) {
      throw new SkillArchiveError("archive-entry-forbidden", `ZIP 条目路径不安全或重复：${name}`, name);
    }
    if ((flags & 0x1) !== 0) throw new SkillArchiveError("archive-entry-forbidden", `不支持加密 ZIP 条目：${name}`, name);
    if (method !== 0 && method !== 8) throw new SkillArchiveError("archive-invalid", `不支持 ZIP 压缩方法 ${method}：${name}`, name);
    if (method === 0 && compressedSize !== uncompressedSize) {
      throw new SkillArchiveError("archive-invalid", `ZIP 未压缩条目大小不一致：${name}`, name);
    }
    const unixMode = externalAttributes >>> 16;
    const unixType = unixMode & 0xf000;
    if (unixType !== 0 && unixType !== 0x4000 && unixType !== 0x8000) {
      throw new SkillArchiveError("archive-entry-forbidden", `ZIP 不允许符号链接或特殊文件：${name}`, name);
    }

    const directory = name.endsWith("/") || unixType === 0x4000 || (externalAttributes & 0x10) !== 0;
    names.add(logicalPath);
    totalCompressedBytes += compressedSize;
    totalUncompressedBytes += uncompressedSize;
    entries.push({ name, logicalPath, compressedSize, uncompressedSize, directory });
    entryMeta.set(logicalPath, { method, localHeaderOffset });
    cursor = end;
  }
  if (totalUncompressedBytes > MAX_ARCHIVE_UNCOMPRESSED_BYTES) {
    throw new SkillArchiveError("archive-too-large", `ZIP 解压后超过 ${MAX_ARCHIVE_UNCOMPRESSED_BYTES} 字节。`);
  }
  if (totalCompressedBytes > 0 && totalUncompressedBytes / totalCompressedBytes > MAX_ARCHIVE_COMPRESSION_RATIO) {
    throw new SkillArchiveError("archive-compression-ratio", `ZIP 压缩比超过 ${MAX_ARCHIVE_COMPRESSION_RATIO}，疑似压缩炸弹。`);
  }
  const archive: SkillArchive = { sourcePath: absolutePath, entries, totalCompressedBytes, totalUncompressedBytes };
  archiveSourceCache.set(archive, { bytes, entryMeta });
  return archive;
}

/** Extract only after metadata validation, enforcing runtime byte and ratio caps during inflation. */
export function extractZipArchive(
  archive: SkillArchive,
  destination: string,
  options: ExtractZipArchiveOptions = {}
): void {
  const maxUncompressedBytes = options.maxUncompressedBytes ?? MAX_ARCHIVE_UNCOMPRESSED_BYTES;
  const maxCompressionRatio = options.maxCompressionRatio ?? MAX_ARCHIVE_COMPRESSION_RATIO;

  let resolvedArchive = archive;
  let cached = archiveSourceCache.get(archive);
  if (!cached) {
    resolvedArchive = inspectZipArchive(archive.sourcePath);
    cached = archiveSourceCache.get(resolvedArchive);
  }
  if (!cached) {
    throw new SkillArchiveError("archive-invalid", `无法读取 ZIP 缓存内容：${archive.sourcePath}`);
  }

  const { bytes, entryMeta } = cached;
  const totalArchiveCompressedBytes = resolvedArchive.totalCompressedBytes;
  let totalExtractedBytes = 0;

  fs.mkdirSync(destination, { recursive: true });
  for (const entry of resolvedArchive.entries) {
    if (entry.directory) continue;
    const meta = entryMeta.get(entry.logicalPath);
    if (!meta) {
      throw new SkillArchiveError("archive-invalid", `ZIP 条目元数据缺失：${entry.name}`, entry.name);
    }

    const payload = readLocalEntryPayload(bytes, entry, meta);
    const target = path.join(destination, ...entry.logicalPath.split("/"));
    fs.mkdirSync(path.dirname(target), { recursive: true });

    if (meta.method === 0) {
      if (payload.byteLength !== entry.uncompressedSize) {
        throw new SkillArchiveError("archive-invalid", `ZIP 条目实际大小与目录声明不一致：${entry.name}`, entry.name);
      }
      totalExtractedBytes += payload.byteLength;
      assertExtractionLimits(totalExtractedBytes, totalArchiveCompressedBytes, maxUncompressedBytes, maxCompressionRatio, entry.name);
      fs.writeFileSync(target, payload);
      continue;
    }

    let fd: number | null = null;
    let entryExtractedBytes = 0;
    let succeeded = false;
    try {
      fd = fs.openSync(target, "w");
      const inflater = new Inflate((chunk) => {
        if (chunk.byteLength === 0) return;
        entryExtractedBytes += chunk.byteLength;
        totalExtractedBytes += chunk.byteLength;
        assertExtractionLimits(totalExtractedBytes, totalArchiveCompressedBytes, maxUncompressedBytes, maxCompressionRatio, entry.name);
        if (entryExtractedBytes > entry.uncompressedSize) {
          throw new SkillArchiveError(
            "archive-too-large",
            `ZIP 条目实际解压大小超过声明大小（${entry.uncompressedSize} 字节）：${entry.name}`,
            entry.name
          );
        }
        fs.writeSync(fd!, chunk);
      });

      try {
        if (payload.byteLength === 0) {
          inflater.push(payload, true);
        } else {
          for (let offset = 0; offset < payload.byteLength; offset += INFLATE_INPUT_CHUNK_BYTES) {
            const end = Math.min(offset + INFLATE_INPUT_CHUNK_BYTES, payload.byteLength);
            inflater.push(payload.subarray(offset, end), end === payload.byteLength);
          }
        }
      } catch (error) {
        if (error instanceof SkillArchiveError) throw error;
        throw new SkillArchiveError("archive-invalid", error instanceof Error ? error.message : String(error), entry.name);
      }

      if (entryExtractedBytes !== entry.uncompressedSize) {
        throw new SkillArchiveError("archive-invalid", `ZIP 条目实际解压大小与目录声明不一致：${entry.name}`, entry.name);
      }
      succeeded = true;
    } finally {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch { /* ignore close error */ }
      }
      if (!succeeded) {
        fs.rmSync(target, { force: true });
      }
    }
  }
}

function readLocalEntryPayload(bytes: Buffer, entry: SkillArchiveEntry, meta: InternalZipEntryMeta): Uint8Array {
  const offset = meta.localHeaderOffset;
  if (offset + 30 > bytes.length || readUInt32(bytes, offset) !== 0x04034b50) {
    throw new SkillArchiveError("archive-invalid", `ZIP 本地文件头损坏：${entry.name}`, entry.name);
  }
  const localFlags = readUInt16(bytes, offset + 6);
  if ((localFlags & 0x1) !== 0) {
    throw new SkillArchiveError("archive-entry-forbidden", `不支持加密 ZIP 条目：${entry.name}`, entry.name);
  }
  const localMethod = readUInt16(bytes, offset + 8);
  if (localMethod !== meta.method) {
    throw new SkillArchiveError("archive-invalid", `ZIP 本地文件头压缩方法与目录不一致：${entry.name}`, entry.name);
  }
  const localNameLength = readUInt16(bytes, offset + 26);
  const localExtraLength = readUInt16(bytes, offset + 28);
  const dataOffset = offset + 30 + localNameLength + localExtraLength;
  const dataEnd = dataOffset + entry.compressedSize;
  if (dataEnd > bytes.length) {
    throw new SkillArchiveError("archive-invalid", `ZIP 条目数据边界无效：${entry.name}`, entry.name);
  }
  return bytes.subarray(dataOffset, dataEnd);
}

function assertExtractionLimits(
  totalExtractedBytes: number,
  totalArchiveCompressedBytes: number,
  maxUncompressedBytes: number,
  maxCompressionRatio: number,
  entryName: string
): void {
  if (totalExtractedBytes > maxUncompressedBytes) {
    throw new SkillArchiveError("archive-too-large", `ZIP 解压后超过 ${maxUncompressedBytes} 字节。`, entryName);
  }
  if (totalArchiveCompressedBytes > 0 && totalExtractedBytes / totalArchiveCompressedBytes > maxCompressionRatio) {
    throw new SkillArchiveError("archive-compression-ratio", `ZIP 压缩比超过 ${maxCompressionRatio}，疑似压缩炸弹。`, entryName);
  }
}

function findEndOfCentralDirectory(bytes: Buffer): number {
  const start = Math.max(0, bytes.length - 65_557);
  for (let index = bytes.length - 22; index >= start; index--) {
    if (readUInt32(bytes, index) === 0x06054b50) return index;
  }
  return -1;
}

function readUInt16(bytes: Buffer, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readUInt32(bytes: Buffer, offset: number): number {
  return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
}

function decodeZipName(bytes: Uint8Array, flags: number): string {
  if ((flags & 0x800) !== 0) return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  return Buffer.from(bytes).toString("latin1");
}

function normaliseArchivePath(value: string): string {
  return value.replaceAll("\\", "/").replace(/^\.\//, "").replace(/\/+$/, "");
}

function isSafeArchivePath(value: string): boolean {
  return !value.includes("\0") && !value.startsWith("/") && !value.startsWith("//")
    && !/^[A-Za-z]:\//.test(value)
    && value.split("/").every((segment) => segment && segment !== "." && segment !== "..");
}
