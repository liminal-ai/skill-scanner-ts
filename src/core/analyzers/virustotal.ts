import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename, extname } from "node:path";

import { Finding } from "../../types/models.js";
import type { Finding as FindingType } from "../../types/models.js";
import type { Skill, SkillFile } from "../../types/skill.js";
import { BaseAnalyzer } from "./base.js";

export interface VirusTotalAnalyzerOptions {
	apiKey?: string | null;
	enabled?: boolean;
	uploadFiles?: boolean;
	requestTimeoutSeconds?: number;
	analysisPollIntervalSeconds?: number;
	analysisPollTimeoutSeconds?: number;
}

interface VirusTotalHttpResponse {
	status?: number;
	statusCode?: number;
	json?: () => Promise<unknown> | unknown;
}

interface VirusTotalHttpClient {
	get: (url: string, options?: { timeout?: number }) => Promise<VirusTotalHttpResponse>;
	post: (
		url: string,
		options?: {
			timeout?: number;
			body?: unknown;
			headers?: Record<string, string>;
		},
	) => Promise<VirusTotalHttpResponse>;
}

export class VirusTotalAnalyzer extends BaseAnalyzer {
	public static readonly BINARY_EXTENSIONS = new Set<string>([
		".png",
		".jpg",
		".jpeg",
		".gif",
		".bmp",
		".ico",
		".svg",
		".webp",
		".tiff",
		".pdf",
		".doc",
		".docx",
		".xls",
		".xlsx",
		".ppt",
		".pptx",
		".zip",
		".tar",
		".gz",
		".bz2",
		".7z",
		".rar",
		".tgz",
		".exe",
		".dll",
		".so",
		".dylib",
		".bin",
		".com",
		".wasm",
		".class",
		".jar",
		".war",
	]);

	public static readonly EXCLUDED_EXTENSIONS = new Set<string>([
		".py",
		".js",
		".ts",
		".jsx",
		".tsx",
		".java",
		".c",
		".cpp",
		".h",
		".hpp",
		".go",
		".rs",
		".rb",
		".php",
		".swift",
		".kt",
		".cs",
		".vb",
		".md",
		".txt",
		".json",
		".yaml",
		".yml",
		".toml",
		".ini",
		".conf",
		".cfg",
		".xml",
		".html",
		".css",
		".scss",
		".sass",
		".less",
		".sh",
		".bash",
		".zsh",
		".fish",
		".ps1",
		".bat",
		".cmd",
		".sql",
		".graphql",
		".proto",
		".thrift",
		".rst",
		".org",
		".adoc",
		".tex",
	]);

	public readonly apiKey: string | null;
	public readonly enabled: boolean;
	public readonly uploadFiles: boolean;
	public validatedBinaryFiles: string[];
	public readonly baseUrl: string;
	public readonly requestTimeoutSeconds: number;
	public readonly analysisPollIntervalSeconds: number;
	public readonly analysisPollTimeoutSeconds: number;
	public session: VirusTotalHttpClient | null;

	public constructor(options: VirusTotalAnalyzerOptions = {}) {
		super("virustotal_analyzer");
		this.apiKey = options.apiKey ?? null;
		this.enabled = options.enabled ?? this.apiKey !== null;
		this.uploadFiles = options.uploadFiles ?? false;
		this.validatedBinaryFiles = [];
		this.baseUrl = "https://www.virustotal.com/api/v3";
		this.requestTimeoutSeconds = options.requestTimeoutSeconds ?? 10;
		this.analysisPollIntervalSeconds = options.analysisPollIntervalSeconds ?? 10;
		this.analysisPollTimeoutSeconds = options.analysisPollTimeoutSeconds ?? 60;
		this.session = null;
	}

	public analyze(_skill: Skill): FindingType[] {
		void _skill;
		throw new Error("Use analyzeAsync() for async analyzers");
	}

	public async analyzeAsync(_skill: Skill): Promise<FindingType[]> {
		if (!this.enabled) {
			return [];
		}

		const findings: FindingType[] = [];
		const validatedFiles: string[] = [];
		const binaryFiles = _skill.files.filter((skillFile) => this._isBinaryFile(skillFile.relativePath));

		for (const skillFile of binaryFiles) {
			try {
				const fileHash = this._calculateSha256(skillFile.path);
				const [vtResult, hashFound] = await this._queryVirustotal(fileHash);

				if (hashFound && vtResult !== null) {
					const total = this.asNumber(vtResult.total_engines);
					const malicious = this.asNumber(vtResult.malicious);
					const suspicious = this.asNumber(vtResult.suspicious);

					if (malicious > 0) {
						findings.push(this._createFinding(skillFile, fileHash, vtResult));
					} else if (malicious === 0 && suspicious === 0 && total >= 0) {
						validatedFiles.push(skillFile.relativePath);
					}
				} else if (this.uploadFiles) {
					const uploadedResult = await this._uploadAndScan(skillFile.path, fileHash);
					if (uploadedResult) {
						if (this.asNumber(uploadedResult.malicious) > 0) {
							findings.push(this._createFinding(skillFile, fileHash, uploadedResult));
						} else {
							validatedFiles.push(skillFile.relativePath);
						}
					}
				}
			} catch {}
		}

		this.validatedBinaryFiles = validatedFiles;
		return findings;
	}

	public async analyze_async(_skill: Skill): Promise<FindingType[]> {
		return this.analyzeAsync(_skill);
	}

	public _isBinaryFile(_filePath: string): boolean {
		const extension = extname(_filePath).toLowerCase();
		if (VirusTotalAnalyzer.EXCLUDED_EXTENSIONS.has(extension)) {
			return false;
		}
		if (VirusTotalAnalyzer.BINARY_EXTENSIONS.has(extension)) {
			return true;
		}
		return false;
	}

	public _is_binary_file(_filePath: string): boolean {
		return this._isBinaryFile(_filePath);
	}

	public _calculateSha256(_filePath: string): string {
		const fileBytes = readFileSync(_filePath);
		return createHash("sha256").update(fileBytes).digest("hex");
	}

	public _calculate_sha256(_filePath: string): string {
		return this._calculateSha256(_filePath);
	}

	public async _queryVirustotal(_fileHash: string): Promise<[Record<string, unknown> | null, boolean]> {
		const session = this._getSession();
		if (!session) {
			return [null, false];
		}

		try {
			const response = await session.get(`${this.baseUrl}/files/${_fileHash}`, { timeout: this.requestTimeoutSeconds });
			const statusCode = response.status ?? response.statusCode ?? 0;
			if (statusCode === 404) {
				return [null, false];
			}

			if (statusCode !== 200) {
				return [null, false];
			}

			const payload = await this._readResponseJson(response);
			const data = this.asRecord(payload.data);
			const attributes = this.asRecord(data.attributes);
			const stats = this.asRecord(attributes.last_analysis_stats);

			let totalEngines = 0;
			for (const value of Object.values(stats)) {
				if (typeof value === "number") {
					totalEngines += value;
				}
			}

			return [
				{
					malicious: this.asNumber(stats.malicious),
					suspicious: this.asNumber(stats.suspicious),
					undetected: this.asNumber(stats.undetected),
					harmless: this.asNumber(stats.harmless),
					total_engines: totalEngines,
					scan_date: attributes.last_analysis_date,
					permalink: `https://www.virustotal.com/gui/file/${_fileHash}`,
				},
				true,
			];
		} catch {
			return [null, false];
		}
	}

	public async _query_virustotal(_fileHash: string): Promise<[Record<string, unknown> | null, boolean]> {
		return this._queryVirustotal(_fileHash);
	}

	public async _uploadAndScan(_filePath: string, _fileHash: string): Promise<Record<string, unknown> | null> {
		const session = this._getSession();
		if (!session) {
			return null;
		}

		try {
			const fileBytes = readFileSync(_filePath);
			if (fileBytes.byteLength > 32 * 1024 * 1024) {
				return null;
			}

			const formData = new FormData();
			formData.append("file", new Blob([fileBytes]), basename(_filePath));

			const uploadResponse = await session.post(`${this.baseUrl}/files`, {
				timeout: 60,
				body: formData,
			});
			const uploadStatus = uploadResponse.status ?? uploadResponse.statusCode ?? 0;
			if (uploadStatus !== 200) {
				return null;
			}

			const uploadPayload = await this._readResponseJson(uploadResponse);
			const analysisId = this.asString(this.asRecord(uploadPayload.data).id);
			if (analysisId.length === 0) {
				return null;
			}

			const pollIntervalSeconds = Math.max(1, this.analysisPollIntervalSeconds);
			const maxAttempts = Math.max(1, Math.ceil(this.analysisPollTimeoutSeconds / pollIntervalSeconds));
			for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
				await sleep(pollIntervalSeconds * 1000);

				const analysisResponse = await session.get(`${this.baseUrl}/analyses/${analysisId}`, {
					timeout: this.requestTimeoutSeconds,
				});
				const analysisStatus = analysisResponse.status ?? analysisResponse.statusCode ?? 0;
				if (analysisStatus !== 200) {
					continue;
				}

				const analysisPayload = await this._readResponseJson(analysisResponse);
				const attributes = this.asRecord(this.asRecord(analysisPayload.data).attributes);
				const status = this.asString(attributes.status);
				if (status === "completed") {
					const [result] = await this._queryVirustotal(_fileHash);
					if (result && this.asNumber(result.total_engines) > 0) {
						return result;
					}
				}
			}

			const [result] = await this._queryVirustotal(_fileHash);
			return result;
		} catch {
			return null;
		}
	}

	public async _upload_and_scan(_filePath: string, _fileHash: string): Promise<Record<string, unknown> | null> {
		return this._uploadAndScan(_filePath, _fileHash);
	}

	public _createFinding(_skillFile: SkillFile, _fileHash: string, _vtResult: Record<string, unknown>): FindingType {
		const maliciousCount = this.asNumber(_vtResult.malicious);
		const totalEngines = this.asNumber(_vtResult.total_engines);

		let severity: "CRITICAL" | "HIGH" | "MEDIUM" = "MEDIUM";
		if (totalEngines > 0) {
			const detectionRatio = maliciousCount / totalEngines;
			if (detectionRatio >= 0.3) {
				severity = "CRITICAL";
			} else if (detectionRatio >= 0.1) {
				severity = "HIGH";
			}
		}

		return new Finding({
			id: `VT_${_fileHash.slice(0, 8)}`,
			ruleId: "VIRUSTOTAL_MALICIOUS_FILE",
			category: "malware",
			severity,
			title: `Malicious file detected: ${_skillFile.relativePath}`,
			description: `VirusTotal detected this file as malicious. ${maliciousCount}/${totalEngines} security vendors flagged this file. SHA256: ${_fileHash}`,
			filePath: _skillFile.relativePath,
			snippet: `File hash: ${_fileHash}`,
			remediation:
				"Remove this file from the skill package. Binary files flagged by multiple antivirus engines should not be included.",
			analyzer: "virustotal",
			metadata: {
				confidence: maliciousCount >= 5 ? 0.95 : 0.8,
				references: [String(_vtResult.permalink ?? `https://www.virustotal.com/gui/file/${_fileHash}`)],
				file_hash: _fileHash,
			},
		});
	}

	public _create_finding(_skillFile: SkillFile, _fileHash: string, _vtResult: Record<string, unknown>): FindingType {
		return this._createFinding(_skillFile, _fileHash, _vtResult);
	}

	private asRecord(value: unknown): Record<string, unknown> {
		if (value && typeof value === "object" && !Array.isArray(value)) {
			return value as Record<string, unknown>;
		}
		return {};
	}

	private asNumber(value: unknown): number {
		return typeof value === "number" ? value : 0;
	}

	private asString(value: unknown): string {
		return typeof value === "string" ? value : "";
	}

	private async _readResponseJson(response: VirusTotalHttpResponse): Promise<Record<string, unknown>> {
		try {
			if (typeof response.json !== "function") {
				return {};
			}
			const payload = await Promise.resolve(response.json());
			return this.asRecord(payload);
		} catch {
			return {};
		}
	}

	private _getSession(): VirusTotalHttpClient | null {
		if (!this.apiKey) {
			return null;
		}
		if (this.session) {
			return this.session;
		}

		const defaultHeaders = {
			"x-apikey": this.apiKey,
			Accept: "application/json",
		};

		this.session = {
			get: async (url, options = {}) => {
				const response = await this._fetchWithTimeout(url, {
					method: "GET",
					headers: defaultHeaders,
					timeout: options.timeout,
				});
				return {
					status: response.status,
					statusCode: response.status,
					json: async () => response.json(),
				};
			},
			post: async (url, options = {}) => {
				const response = await this._fetchWithTimeout(url, {
					method: "POST",
					headers: { ...defaultHeaders, ...(options.headers ?? {}) },
					timeout: options.timeout,
					body: options.body ?? null,
				});
				return {
					status: response.status,
					statusCode: response.status,
					json: async () => response.json(),
				};
			},
		};
		return this.session;
	}

	private async _fetchWithTimeout(
		url: string,
		options: {
			method: "GET" | "POST";
			headers: Record<string, string>;
			timeout?: number;
			body?: unknown;
		},
	): Promise<Response> {
		const controller = new AbortController();
		const timeoutSeconds = options.timeout ?? this.requestTimeoutSeconds;
		const timeoutHandle = setTimeout(() => {
			controller.abort();
		}, timeoutSeconds * 1000);

		try {
			return await fetch(url, {
				method: options.method,
				headers: options.headers,
				body: (options.body ?? undefined) as never,
				signal: controller.signal,
			});
		} finally {
			clearTimeout(timeoutHandle);
		}
	}
}

function sleep(milliseconds: number): Promise<void> {
	return new Promise((resolve) => {
		setTimeout(resolve, milliseconds);
	});
}
