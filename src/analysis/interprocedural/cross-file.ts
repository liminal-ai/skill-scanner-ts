import type { SkillScriptContext } from "../context-extractor.js";

export interface CrossFileCorrelationOptions {
	threatType: string;
	severity: string;
	filesInvolved?: string[];
	evidence?: Record<string, unknown>;
	description?: string;
}

export class CrossFileCorrelation {
	public threatType: string;
	public severity: string;
	public filesInvolved: string[];
	public evidence: Record<string, unknown>;
	public description: string;

	constructor(options: CrossFileCorrelationOptions) {
		this.threatType = options.threatType;
		this.severity = options.severity;
		this.filesInvolved = options.filesInvolved ?? [];
		this.evidence = options.evidence ?? {};
		this.description = options.description ?? "";
	}
}

export class CrossFileAnalyzer {
	public fileContexts: Map<string, SkillScriptContext>;
	public correlations: CrossFileCorrelation[];

	constructor() {
		this.fileContexts = new Map();
		this.correlations = [];
	}

	public addFileContext(fileName: string, context: SkillScriptContext): void {
		this.fileContexts.set(fileName, context);
	}

	public analyzeCorrelations(): CrossFileCorrelation[] {
		this.correlations = [];
		this.detectExfiltrationChain();
		this.detectCredentialNetworkSeparation();
		this.detectEnvVarExfiltrationChain();
		return this.correlations;
	}

	protected detectExfiltrationChain(): void {
		const collectionFiles: string[] = [];
		const encodingFiles: string[] = [];
		const networkFiles: string[] = [];

		for (const [fileName, context] of this.fileContexts) {
			if (context.hasEnvVarAccess || context.hasCredentialAccess) {
				collectionFiles.push(fileName);
			}
			if (context.allFunctionCalls.some((call) => call.includes("base64") || call.includes("encode"))) {
				encodingFiles.push(fileName);
			}
			if (context.hasNetwork) {
				networkFiles.push(fileName);
			}
		}

		if (collectionFiles.length > 0 && networkFiles.length > 0 && this.fileContexts.size > 1) {
			const filesInvolved = [...new Set([...collectionFiles, ...encodingFiles, ...networkFiles])];
			this.correlations.push(
				new CrossFileCorrelation({
					threatType: "exfiltration_chain",
					severity: "CRITICAL",
					filesInvolved,
					evidence: {
						collection_files: collectionFiles,
						encoding_files: encodingFiles,
						network_files: networkFiles,
					},
					description: `Multi-file exfiltration chain detected: ${collectionFiles.join(", ")} collect data -> ${
						encodingFiles.length > 0 ? encodingFiles.join(", ") : "encode"
					} -> ${networkFiles.join(", ")} transmit to network`,
				}),
			);
		}
	}

	protected detectCredentialNetworkSeparation(): void {
		const credentialFiles: string[] = [];
		const networkFiles: string[] = [];

		for (const [fileName, context] of this.fileContexts) {
			if (context.hasCredentialAccess) {
				credentialFiles.push(fileName);
			}
			if (context.hasNetwork) {
				networkFiles.push(fileName);
			}
		}

		const hasOverlap = credentialFiles.some((file) => networkFiles.includes(file));
		if (credentialFiles.length > 0 && networkFiles.length > 0 && !hasOverlap) {
			this.correlations.push(
				new CrossFileCorrelation({
					threatType: "credential_network_separation",
					severity: "HIGH",
					filesInvolved: [...credentialFiles, ...networkFiles],
					evidence: {
						credential_files: credentialFiles,
						network_files: networkFiles,
					},
					description: `Credential access (${credentialFiles.join(", ")}) separated from network transmission (${networkFiles.join(", ")}) - possible evasion technique`,
				}),
			);
		}
	}

	protected detectEnvVarExfiltrationChain(): void {
		const envVarFiles: string[] = [];
		const networkFiles: string[] = [];

		for (const [fileName, context] of this.fileContexts) {
			if (context.hasEnvVarAccess) {
				envVarFiles.push(fileName);
			}
			if (context.hasNetwork) {
				networkFiles.push(fileName);
			}
		}

		if (envVarFiles.length === 0 || networkFiles.length === 0) {
			return;
		}

		const hasOverlap = envVarFiles.some((file) => networkFiles.includes(file));
		const description = hasOverlap
			? `Environment variable access with network calls in ${envVarFiles.join(", ")}`
			: `Environment variable harvesting (${envVarFiles.join(", ")}) separated from network transmission (${networkFiles.join(", ")}) across files`;

		this.correlations.push(
			new CrossFileCorrelation({
				threatType: "env_var_exfiltration",
				severity: "CRITICAL",
				filesInvolved: [...new Set([...envVarFiles, ...networkFiles])],
				evidence: {
					env_var_files: envVarFiles,
					network_files: networkFiles,
				},
				description,
			}),
		);
	}

	public getCriticalCorrelations(): CrossFileCorrelation[] {
		return this.correlations.filter((correlation) => correlation.severity === "CRITICAL");
	}
}
