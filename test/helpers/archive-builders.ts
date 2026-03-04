import { deflateRawSync, gzipSync } from "node:zlib";

interface ZipEntryInput {
	name: string;
	data: string | Uint8Array;
	compression?: "store" | "deflate";
	externalAttributes?: number;
}

interface BuiltZipEntry {
	nameBytes: Buffer;
	compressedData: Buffer;
	uncompressedData: Buffer;
	compressionMethod: number;
	crc32: number;
	externalAttributes: number;
	localHeaderOffset: number;
}

interface TarEntryInput {
	name: string;
	data?: string | Uint8Array;
	type?: "file" | "symlink" | "hardlink";
	linkname?: string;
	mode?: number;
}

const CRC32_TABLE = buildCrc32Table();

function buildCrc32Table(): Uint32Array {
	const table = new Uint32Array(256);
	for (let i = 0; i < 256; i += 1) {
		let c = i;
		for (let j = 0; j < 8; j += 1) {
			c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
		}
		table[i] = c >>> 0;
	}
	return table;
}

function crc32(data: Buffer): number {
	let crc = 0xffffffff;
	for (const byte of data) {
		const tableValue = CRC32_TABLE[(crc ^ byte) & 0xff];
		crc = (tableValue ?? 0) ^ (crc >>> 8);
	}
	return (crc ^ 0xffffffff) >>> 0;
}

function toBuffer(input: string | Uint8Array): Buffer {
	return typeof input === "string" ? Buffer.from(input, "utf-8") : Buffer.from(input);
}

function toDosTimeParts(date: Date): { time: number; date: number } {
	const seconds = Math.floor(date.getSeconds() / 2);
	const minutes = date.getMinutes();
	const hours = date.getHours();
	const day = date.getDate();
	const month = date.getMonth() + 1;
	const year = date.getFullYear() - 1980;
	return {
		time: (hours << 11) | (minutes << 5) | seconds,
		date: (year << 9) | (month << 5) | day,
	};
}

function buildZipEntry(input: ZipEntryInput): BuiltZipEntry {
	const nameBytes = Buffer.from(input.name, "utf-8");
	const uncompressedData = toBuffer(input.data);
	const compression = input.compression ?? "store";
	const compressedData = compression === "deflate" ? deflateRawSync(uncompressedData) : uncompressedData;
	return {
		nameBytes,
		compressedData,
		uncompressedData,
		compressionMethod: compression === "deflate" ? 8 : 0,
		crc32: crc32(uncompressedData),
		externalAttributes: input.externalAttributes ?? 0,
		localHeaderOffset: 0,
	};
}

export function buildZipArchive(entries: ZipEntryInput[]): Buffer {
	const builtEntries = entries.map(buildZipEntry);
	const localParts: Buffer[] = [];
	const centralParts: Buffer[] = [];
	let offset = 0;
	const { time, date } = toDosTimeParts(new Date(2001, 0, 1, 0, 0, 0));

	for (const entry of builtEntries) {
		entry.localHeaderOffset = offset;
		const localHeader = Buffer.alloc(30);
		localHeader.writeUInt32LE(0x04034b50, 0);
		localHeader.writeUInt16LE(20, 4);
		localHeader.writeUInt16LE(0, 6);
		localHeader.writeUInt16LE(entry.compressionMethod, 8);
		localHeader.writeUInt16LE(time, 10);
		localHeader.writeUInt16LE(date, 12);
		localHeader.writeUInt32LE(entry.crc32, 14);
		localHeader.writeUInt32LE(entry.compressedData.length, 18);
		localHeader.writeUInt32LE(entry.uncompressedData.length, 22);
		localHeader.writeUInt16LE(entry.nameBytes.length, 26);
		localHeader.writeUInt16LE(0, 28);
		localParts.push(localHeader, entry.nameBytes, entry.compressedData);
		offset += localHeader.length + entry.nameBytes.length + entry.compressedData.length;
	}

	const centralStart = offset;
	for (const entry of builtEntries) {
		const centralHeader = Buffer.alloc(46);
		centralHeader.writeUInt32LE(0x02014b50, 0);
		centralHeader.writeUInt16LE(0x0314, 4);
		centralHeader.writeUInt16LE(20, 6);
		centralHeader.writeUInt16LE(0, 8);
		centralHeader.writeUInt16LE(entry.compressionMethod, 10);
		centralHeader.writeUInt16LE(time, 12);
		centralHeader.writeUInt16LE(date, 14);
		centralHeader.writeUInt32LE(entry.crc32, 16);
		centralHeader.writeUInt32LE(entry.compressedData.length, 20);
		centralHeader.writeUInt32LE(entry.uncompressedData.length, 24);
		centralHeader.writeUInt16LE(entry.nameBytes.length, 28);
		centralHeader.writeUInt16LE(0, 30);
		centralHeader.writeUInt16LE(0, 32);
		centralHeader.writeUInt16LE(0, 34);
		centralHeader.writeUInt16LE(0, 36);
		centralHeader.writeUInt32LE(entry.externalAttributes >>> 0, 38);
		centralHeader.writeUInt32LE(entry.localHeaderOffset, 42);
		centralParts.push(centralHeader, entry.nameBytes);
		offset += centralHeader.length + entry.nameBytes.length;
	}

	const centralSize = offset - centralStart;
	const endRecord = Buffer.alloc(22);
	endRecord.writeUInt32LE(0x06054b50, 0);
	endRecord.writeUInt16LE(0, 4);
	endRecord.writeUInt16LE(0, 6);
	endRecord.writeUInt16LE(builtEntries.length, 8);
	endRecord.writeUInt16LE(builtEntries.length, 10);
	endRecord.writeUInt32LE(centralSize, 12);
	endRecord.writeUInt32LE(centralStart, 16);
	endRecord.writeUInt16LE(0, 20);

	return Buffer.concat([...localParts, ...centralParts, endRecord]);
}

function writeTarString(buffer: Buffer, offset: number, length: number, value: string): void {
	const bytes = Buffer.from(value, "utf-8");
	const slice = bytes.subarray(0, length);
	slice.copy(buffer, offset);
}

function writeTarOctal(buffer: Buffer, offset: number, length: number, value: number): void {
	const octal = value.toString(8).padStart(length - 1, "0");
	writeTarString(buffer, offset, length - 1, octal);
	buffer[offset + length - 1] = 0;
}

function buildTarHeader(entry: TarEntryInput, size: number): Buffer {
	const header = Buffer.alloc(512, 0);
	writeTarString(header, 0, 100, entry.name);
	writeTarOctal(header, 100, 8, entry.mode ?? 0o644);
	writeTarOctal(header, 108, 8, 0);
	writeTarOctal(header, 116, 8, 0);
	writeTarOctal(header, 124, 12, size);
	writeTarOctal(header, 136, 12, 0);
	for (let i = 148; i < 156; i += 1) {
		header[i] = 0x20;
	}
	const type = entry.type ?? "file";
	header[156] = type === "symlink" ? "2".charCodeAt(0) : type === "hardlink" ? "1".charCodeAt(0) : "0".charCodeAt(0);
	writeTarString(header, 157, 100, entry.linkname ?? "");
	writeTarString(header, 257, 6, "ustar\0");
	writeTarString(header, 263, 2, "00");
	writeTarString(header, 265, 32, "root");
	writeTarString(header, 297, 32, "root");

	let checksum = 0;
	for (const byte of header) {
		checksum += byte;
	}
	const checksumOctal = checksum.toString(8).padStart(6, "0");
	writeTarString(header, 148, 6, checksumOctal);
	header[154] = 0;
	header[155] = 0x20;
	return header;
}

function padToBlock(buffer: Buffer): Buffer {
	const remainder = buffer.length % 512;
	if (remainder === 0) {
		return buffer;
	}
	return Buffer.concat([buffer, Buffer.alloc(512 - remainder, 0)]);
}

export function buildTarArchive(entries: TarEntryInput[]): Buffer {
	const chunks: Buffer[] = [];
	for (const entry of entries) {
		const type = entry.type ?? "file";
		const data = type === "file" ? toBuffer(entry.data ?? "") : Buffer.alloc(0);
		chunks.push(buildTarHeader(entry, data.length));
		if (data.length > 0) {
			chunks.push(padToBlock(data));
		}
	}
	chunks.push(Buffer.alloc(1024, 0));
	return Buffer.concat(chunks);
}

export function buildTarGzArchive(entries: TarEntryInput[]): Buffer {
	return gzipSync(buildTarArchive(entries));
}
