import { existsSync } from "node:fs";
import { resolve } from "node:path";

import { Language, Parser } from "web-tree-sitter";

export type SupportedTreeSitterLanguage = "python" | "bash";

interface LanguageSpec {
	wasmFile: string;
}

const LANGUAGE_SPECS: Record<SupportedTreeSitterLanguage, LanguageSpec> = {
	python: { wasmFile: "tree-sitter-python/tree-sitter-python.wasm" },
	bash: { wasmFile: "tree-sitter-bash/tree-sitter-bash.wasm" },
};

export interface ParserSession {
	parser: Parser;
	language: Language;
	dispose: () => void;
}

export class TreeSitterSetup {
	private static instance: TreeSitterSetup | null = null;

	private initialized = false;
	private initPromise: Promise<void> | null = null;
	private readonly languages = new Map<SupportedTreeSitterLanguage, Language>();
	private readonly languagePromises = new Map<SupportedTreeSitterLanguage, Promise<Language>>();

	public static getInstance(): TreeSitterSetup {
		if (TreeSitterSetup.instance === null) {
			TreeSitterSetup.instance = new TreeSitterSetup();
		}
		return TreeSitterSetup.instance;
	}

	public async initialize(): Promise<void> {
		if (this.initialized) {
			return;
		}
		if (this.initPromise !== null) {
			await this.initPromise;
			return;
		}

		this.initPromise = Parser.init().then(() => {
			this.initialized = true;
		});
		try {
			await this.initPromise;
		} finally {
			this.initPromise = null;
		}
	}

	public async loadLanguage(language: SupportedTreeSitterLanguage): Promise<Language> {
		const cached = this.languages.get(language);
		if (cached !== undefined) {
			return cached;
		}
		if (!this.initialized) {
			await this.initialize();
		}

		const inFlight = this.languagePromises.get(language);
		if (inFlight !== undefined) {
			return inFlight;
		}

		const languagePromise = Language.load(this.getWasmPath(language)).then((loadedLanguage) => {
			this.languages.set(language, loadedLanguage);
			this.languagePromises.delete(language);
			return loadedLanguage;
		});
		this.languagePromises.set(language, languagePromise);

		try {
			return await languagePromise;
		} catch (error) {
			this.languagePromises.delete(language);
			throw error;
		}
	}

	public async createParser(language: SupportedTreeSitterLanguage): Promise<ParserSession> {
		const loadedLanguage = await this.loadLanguage(language);
		const parser = new Parser();
		parser.setLanguage(loadedLanguage);

		let disposed = false;
		const dispose = (): void => {
			if (disposed) {
				return;
			}
			disposed = true;
			parser.delete();
		};

		return {
			parser,
			language: loadedLanguage,
			dispose,
		};
	}

	public getWasmPath(language: SupportedTreeSitterLanguage): string {
		const spec = LANGUAGE_SPECS[language];
		const wasmPath = resolve(process.cwd(), "node_modules", spec.wasmFile);
		if (!existsSync(wasmPath)) {
			throw new Error(`Tree-sitter grammar WASM not found for ${language}: ${wasmPath}`);
		}
		return wasmPath;
	}
}
