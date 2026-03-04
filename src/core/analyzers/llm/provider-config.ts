import { anthropic, createAnthropic } from "@ai-sdk/anthropic";
import { createOpenAI, openai } from "@ai-sdk/openai";
import { createOllama } from "ollama-ai-provider-v2";

import type { SkillScannerConfig } from "../../../types/config.js";

export interface ProviderConfigOptions {
	model: string;
	apiKey?: string | null;
	baseUrl?: string | null;
	apiVersion?: string | null;
	awsRegion?: string | null;
	awsProfile?: string | null;
	awsSessionToken?: string | null;
}

export interface LlmRequestParams {
	apiKey?: string;
	baseUrl?: string;
	apiVersion?: string;
	awsRegionName?: string;
	awsProfileName?: string;
	awsSessionToken?: string;
}

export class ProviderConfig {
	public model: string;
	public apiKey: string | null;
	public baseUrl: string | null;
	public apiVersion: string | null;
	public awsRegion: string;
	public awsProfile: string | null;
	public awsSessionToken: string | null;

	public isBedrock: boolean;
	public isGemini: boolean;
	public isAzure: boolean;
	public isVertex: boolean;
	public isOllama: boolean;
	public isOpenrouter: boolean;
	private usingEntraId: boolean;

	constructor(options: ProviderConfigOptions) {
		this.model = options.model;
		this.apiKey = options.apiKey ?? process.env.SKILL_SCANNER_LLM_API_KEY ?? null;
		this.baseUrl = options.baseUrl ?? null;
		this.apiVersion = options.apiVersion ?? null;
		this.awsRegion = options.awsRegion ?? process.env.AWS_REGION ?? "us-east-1";
		this.awsProfile = options.awsProfile ?? process.env.AWS_PROFILE ?? null;
		this.awsSessionToken = options.awsSessionToken ?? process.env.AWS_SESSION_TOKEN ?? null;

		const modelLower = this.model.toLowerCase();
		this.isBedrock = modelLower.startsWith("bedrock/") || modelLower.includes("bedrock/");
		this.isGemini = modelLower.startsWith("gemini/") || modelLower.includes("gemini");
		this.isAzure = modelLower.startsWith("azure/") || modelLower.includes("azure");
		this.isVertex = modelLower.startsWith("vertex_ai/") || modelLower.includes("vertex");
		this.isOllama = modelLower.startsWith("ollama/");
		this.isOpenrouter = modelLower.startsWith("openrouter/");
		this.usingEntraId = false;
	}

	public validate(): void {
		if (this.isBedrock || this.isOllama) {
			return;
		}
		if (this.apiKey) {
			return;
		}

		if (this.isAzure) {
			throw new Error(
				`No API key or Entra ID credentials found for Azure model ${this.model}. Set SKILL_SCANNER_LLM_API_KEY or configure Azure credentials.`,
			);
		}

		throw new Error(`API key required for model ${this.model}`);
	}

	public getRequestParams(): LlmRequestParams {
		const params: LlmRequestParams = {};

		if (this.apiKey) {
			if (this.isAzure && this.usingEntraId) {
				params.apiKey = undefined;
			} else {
				params.apiKey = this.apiKey;
			}
		}
		if (this.baseUrl) {
			params.baseUrl = this.baseUrl;
		}
		if (this.apiVersion) {
			params.apiVersion = this.apiVersion;
		}
		if (this.isBedrock) {
			params.awsRegionName = this.awsRegion;
			if (this.awsProfile) {
				params.awsProfileName = this.awsProfile;
			}
			if (this.awsSessionToken) {
				params.awsSessionToken = this.awsSessionToken;
			}
		}

		return params;
	}

	public static getModel(config: SkillScannerConfig): unknown {
		const model = config.llmModel ?? "claude-3-5-sonnet-20241022";
		const modelLower = model.toLowerCase();
		const apiKey = config.llmProviderApiKey ?? process.env.SKILL_SCANNER_LLM_API_KEY ?? undefined;
		const baseURL = config.llmBaseUrl ?? undefined;

		if (modelLower.startsWith("ollama/")) {
			const provider = createOllama(baseURL ? { baseURL } : undefined);
			return provider(model.slice("ollama/".length));
		}

		if (modelLower.startsWith("openrouter/")) {
			const provider = createOpenAI({
				apiKey,
				baseURL: baseURL ?? "https://openrouter.ai/api/v1",
				name: "openrouter",
			});
			return provider(model.slice("openrouter/".length));
		}

		if (modelLower.startsWith("azure/")) {
			const provider = createOpenAI({
				apiKey,
				baseURL,
				name: "azure",
			});
			return provider(model.slice("azure/".length));
		}

		if (modelLower.startsWith("bedrock/")) {
			throw new Error("AWS Bedrock is not yet supported by the TypeScript provider adapter.");
		}

		if (modelLower.startsWith("vertex_ai/") || modelLower.includes("vertex")) {
			throw new Error("GCP Vertex AI is not yet supported by the TypeScript provider adapter.");
		}

		if (modelLower.startsWith("gemini/") || modelLower.startsWith("models/gemini-")) {
			throw new Error("Gemini direct provider is not configured in this build.");
		}

		if (modelLower.includes("claude") || modelLower.startsWith("anthropic/")) {
			if (baseURL || apiKey) {
				const provider = createAnthropic({
					apiKey,
					baseURL,
				});
				const normalizedModel = modelLower.startsWith("anthropic/") ? model.slice("anthropic/".length) : model;
				return provider(normalizedModel);
			}
			return anthropic(model);
		}

		if (baseURL || apiKey) {
			const provider = createOpenAI({ apiKey, baseURL });
			return provider(model);
		}

		return openai(model);
	}
}
