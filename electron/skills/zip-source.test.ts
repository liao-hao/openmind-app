import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { Deflate, strToU8, zipSync } from "fflate";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  extractZipArchive,
  inspectZipArchive,
  MAX_ARCHIVE_UNCOMPRESSED_BYTES,
  SkillArchiveError
} from "./zip-source";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

type RawZipEntrySpec = {
  name: string;
  method: 0 | 8;
  compressedPayload: Uint8Array;
  declaredUncompressedSize: number;
  externalAttributes?: number;
};

/** Build a minimal valid ZIP archive with explicit Central Directory metadata for testing. */
function buildRawZip(entries: RawZipEntrySpec[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let localOffset = 0;

  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, "utf8");
    const compressedSize = entry.compressedPayload.byteLength;
    const uncompressedSize = entry.declaredUncompressedSize >>> 0;
    const flags = 0x0800; // UTF-8 filename

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(entry.method, 8);
    lfh.writeUInt32LE(compressedSize, 18);
    lfh.writeUInt32LE(uncompressedSize, 22);
    lfh.writeUInt16LE(nameBytes.length, 26);
    lfh.writeUInt16LE(0, 28);

    const payloadBuf = Buffer.from(entry.compressedPayload);
    localParts.push(lfh, nameBytes, payloadBuf);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x0314, 4); // UNIX creator, version 2.0
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(flags, 8);
    cdh.writeUInt16LE(entry.method, 10);
    cdh.writeUInt32LE(compressedSize, 20);
    cdh.writeUInt32LE(uncompressedSize, 24);
    cdh.writeUInt16LE(nameBytes.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt32LE((entry.externalAttributes ?? 0) >>> 0, 38);
    cdh.writeUInt32LE(localOffset, 42);

    centralParts.push(cdh, nameBytes);
    localOffset += lfh.length + nameBytes.length + payloadBuf.length;
  }

  const centralBuffer = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuffer.length, 12);
  eocd.writeUInt32LE(localOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuffer, eocd]);
}

/** Compress `totalMegabytes` of zero bytes using native zlib and constant ~1 MB memory. */
function buildDeflatedZeroBomb(totalMegabytes: number, level = 9): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    const deflater = zlib.createDeflateRaw({ level });
    deflater.on("data", (chunk: Buffer) => chunks.push(chunk));
    deflater.on("error", reject);
    deflater.on("end", () => resolve(Buffer.concat(chunks)));
    const oneMbZeros = Buffer.alloc(1024 * 1024);
    for (let i = 0; i < totalMegabytes; i++) {
      deflater.write(oneMbZeros);
    }
    deflater.end();
  });
}

function expectArchiveError(fn: () => void, expectedCode: SkillArchiveError["code"]): void {
  try {
    fn();
    expect.unreachable(`Expected SkillArchiveError(${expectedCode})`);
  } catch (error) {
    expect(error).toBeInstanceOf(SkillArchiveError);
    expect((error as SkillArchiveError).code).toBe(expectedCode);
  }
}

describe("zip-source hardening", () => {
  it("rejects a crafted ZIP bomb whose Central Directory claims a small uncompressedSize without decompressing unbounded data", async () => {
    const root = createTempDir("openmind-zip-bomb-");
    const archivePath = path.join(root, "spoofed-bomb.zip");
    const extractDir = path.join(root, "out");

    // 260 MB (> MAX_ARCHIVE_UNCOMPRESSED_BYTES = 250 MB) of zeros compresses to ~265 KB.
    const totalMb = Math.ceil(MAX_ARCHIVE_UNCOMPRESSED_BYTES / (1024 * 1024)) + 10;
    const compressedPayload = await buildDeflatedZeroBomb(totalMb);
    const zipBytes = buildRawZip([
      {
        name: "bomb.bin",
        method: 8,
        compressedPayload,
        declaredUncompressedSize: 16,
        externalAttributes: 0o100644 << 16
      }
    ]);
    fs.writeFileSync(archivePath, zipBytes);

    // Central Directory claims only 16 bytes, so metadata inspection passes.
    const archive = inspectZipArchive(archivePath);
    expect(archive.totalUncompressedBytes).toBe(16);

    const startedAt = Date.now();
    expectArchiveError(() => extractZipArchive(archive, extractDir), "archive-too-large");
    const elapsedMs = Date.now() - startedAt;

    // Must abort early instead of inflating all 260 MB, and must clean up partial output.
    expect(elapsedMs).toBeLessThan(2_000);
    expect(fs.existsSync(path.join(extractDir, "bomb.bin"))).toBe(false);
  });

  it("rejects during extraction when actual inflated output exceeds MAX_ARCHIVE_COMPRESSION_RATIO despite spoofed Central Directory metadata", async () => {
    const root = createTempDir("openmind-zip-ratio-");
    const archivePath = path.join(root, "ratio-bomb.zip");
    const extractDir = path.join(root, "out");

    // 5 MB of zeros compresses to ~5,100 bytes (actual ratio > 1,000).
    // Claim an uncompressedSize of ~950x compressed size so inspectZipArchive passes.
    const compressedPayload = await buildDeflatedZeroBomb(5);
    const declaredSafeSize = Math.floor(compressedPayload.byteLength * 950);
    const zipBytes = buildRawZip([
      {
        name: "ratio.bin",
        method: 8,
        compressedPayload,
        declaredUncompressedSize: declaredSafeSize,
        externalAttributes: 0o100644 << 16
      }
    ]);
    fs.writeFileSync(archivePath, zipBytes);

    const archive = inspectZipArchive(archivePath);
    expectArchiveError(() => extractZipArchive(archive, extractDir), "archive-compression-ratio");
    expect(fs.existsSync(path.join(extractDir, "ratio.bin"))).toBe(false);
  });

  it("enforces runtime total extracted byte cap across entries", () => {
    const root = createTempDir("openmind-zip-cap-");
    const archivePath = path.join(root, "multi-entry.zip");
    const extractDir = path.join(root, "out");

    const payload = Buffer.alloc(64 * 1024, 0x41);
    fs.writeFileSync(
      archivePath,
      zipSync({
        "a.txt": payload,
        "b.txt": payload
      })
    );

    const archive = inspectZipArchive(archivePath);
    expectArchiveError(
      () => extractZipArchive(archive, extractDir, { maxUncompressedBytes: 80 * 1024 }),
      "archive-too-large"
    );
    expect(fs.existsSync(path.join(extractDir, "b.txt"))).toBe(false);
  });

  it("rejects a ZIP whose Central Directory over-claims uncompressedSize relative to actual inflated bytes", () => {
    const root = createTempDir("openmind-zip-overclaim-");
    const archivePath = path.join(root, "overclaim.zip");
    const extractDir = path.join(root, "out");

    const compressedChunks: Uint8Array[] = [];
    const deflater = new Deflate({ level: 6 }, (chunk) => compressedChunks.push(chunk));
    deflater.push(strToU8("hello"), true);
    const zipBytes = buildRawZip([
      {
        name: "hello.txt",
        method: 8,
        compressedPayload: Buffer.concat(compressedChunks),
        declaredUncompressedSize: 100,
        externalAttributes: 0o100644 << 16
      }
    ]);
    fs.writeFileSync(archivePath, zipBytes);

    const archive = inspectZipArchive(archivePath);
    expectArchiveError(() => extractZipArchive(archive, extractDir), "archive-invalid");
    expect(fs.existsSync(path.join(extractDir, "hello.txt"))).toBe(false);
  });

  it("accepts standard POSIX regular files (0o100644 / 0o100755) and directories (0o040755)", () => {
    const root = createTempDir("openmind-zip-posix-ok-");
    const archivePath = path.join(root, "posix-regular.zip");
    const extractDir = path.join(root, "out");

    const readmePayload = Buffer.from("hello posix\n", "utf8");
    const scriptChunks: Uint8Array[] = [];
    const deflater = new Deflate({ level: 6 }, (chunk) => scriptChunks.push(chunk));
    const scriptBytes = strToU8("#!/bin/sh\necho ok\n");
    deflater.push(scriptBytes, true);

    const zipBytes = buildRawZip([
      {
        name: "scripts/",
        method: 0,
        compressedPayload: Buffer.alloc(0),
        declaredUncompressedSize: 0,
        externalAttributes: (0o040755 << 16) | 0x10
      },
      {
        name: "README.md",
        method: 0,
        compressedPayload: readmePayload,
        declaredUncompressedSize: readmePayload.length,
        externalAttributes: 0o100644 << 16
      },
      {
        name: "scripts/run.sh",
        method: 8,
        compressedPayload: Buffer.concat(scriptChunks),
        declaredUncompressedSize: scriptBytes.byteLength,
        externalAttributes: 0o100755 << 16
      }
    ]);
    fs.writeFileSync(archivePath, zipBytes);

    const archive = inspectZipArchive(archivePath);
    expect(archive.entries.map((entry) => entry.logicalPath)).toEqual(["scripts", "README.md", "scripts/run.sh"]);
    expect(archive.entries[0].directory).toBe(true);
    expect(archive.entries[1].directory).toBe(false);
    expect(archive.entries[2].directory).toBe(false);

    extractZipArchive(archive, extractDir);
    expect(fs.readFileSync(path.join(extractDir, "README.md"), "utf8")).toBe("hello posix\n");
    expect(fs.readFileSync(path.join(extractDir, "scripts", "run.sh"), "utf8")).toBe("#!/bin/sh\necho ok\n");
  });

  it.each([
    ["symlink (S_IFLNK)", 0o120777],
    ["FIFO (S_IFIFO)", 0o010644],
    ["character device (S_IFCHR)", 0o020644],
    ["block device (S_IFBLK)", 0o060644],
    ["socket (S_IFSOCK)", 0o140755]
  ])("rejects POSIX %s entries with archive-entry-forbidden", (_label, mode) => {
    const root = createTempDir("openmind-zip-posix-bad-");
    const archivePath = path.join(root, "forbidden.zip");
    const payload = Buffer.from("/etc/passwd", "utf8");

    const zipBytes = buildRawZip([
      {
        name: "bad-entry",
        method: 0,
        compressedPayload: payload,
        declaredUncompressedSize: payload.length,
        externalAttributes: mode << 16
      }
    ]);
    fs.writeFileSync(archivePath, zipBytes);

    expectArchiveError(() => inspectZipArchive(archivePath), "archive-entry-forbidden");
  });

  it("reads the archive file only once across inspectZipArchive and extractZipArchive", () => {
    const root = createTempDir("openmind-zip-single-read-");
    const archivePath = path.join(root, "single-read.zip");
    const extractDir = path.join(root, "out");

    fs.writeFileSync(
      archivePath,
      zipSync({
        "manifest.txt": strToU8("ok\n"),
        "nested/empty.txt": new Uint8Array(0)
      })
    );

    const readSpy = vi.spyOn(fs, "readFileSync");
    const archive = inspectZipArchive(archivePath);
    extractZipArchive(archive, extractDir);

    const archiveReads = readSpy.mock.calls.filter(([filePath]) => path.resolve(String(filePath)) === path.resolve(archivePath));
    expect(archiveReads).toHaveLength(1);
    expect(fs.readFileSync(path.join(extractDir, "manifest.txt"), "utf8")).toBe("ok\n");
    expect(fs.readFileSync(path.join(extractDir, "nested", "empty.txt")).byteLength).toBe(0);
  });
});
