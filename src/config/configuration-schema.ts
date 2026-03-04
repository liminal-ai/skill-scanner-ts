import { z } from "zod";

export const outputFormatValues = ["human", "json", "sarif", "markdown"] as const;
export const failOnSeverityValues = ["critical", "high", "medium", "low", "info"] as const;
export const policyPresetValues = ["strict", "balanced", "permissive"] as const;
export const llmProviderValues = ["openai", "anthropic", "ollama"] as const;

export const configurationSchema = z.object({
	policy: z.enum(policyPresetValues).optional(),
	policyFile: z.string().min(1).optional(),
	customRules: z.string().min(1).optional(),
	failOn: z.enum(failOnSeverityValues).optional(),
	format: z.enum(outputFormatValues).optional(),
	useLlm: z.boolean().optional(),
	useBehavioral: z.boolean().optional(),
	useTrigger: z.boolean().optional(),
	useVirustotal: z.boolean().optional(),
	llmProvider: z.enum(llmProviderValues).optional(),
	llmApiKey: z.string().min(1).optional(),
	llmModel: z.string().min(1).optional(),
	virustotalApiKey: z.string().min(1).optional(),
	recursive: z.boolean().optional(),
	checkOverlap: z.boolean().optional(),
	lenient: z.boolean().optional(),
	verbose: z.boolean().optional(),
});

export type SkillScannerConfiguration = z.infer<typeof configurationSchema>;

export function validateConfiguration(config: unknown): SkillScannerConfiguration {
	return configurationSchema.parse(config);
}

export function safeValidateConfiguration(config: unknown): SkillScannerConfiguration | null {
	const parsed = configurationSchema.safeParse(config);
	if (!parsed.success) {
		return null;
	}
	return parsed.data;
}
