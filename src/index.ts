/**
 * skill-scanner-ts SDK public exports.
 */

export {
	ConfigurationError,
	NotImplementedError,
	SkillAnalysisError,
	SkillLoadError,
	SkillScannerError,
	SkillValidationError,
} from "./errors/index.js";

export { SkillScannerConstants } from "./config/constants.js";

export {
	getFileType,
	isBinaryFile,
	readFileSafe,
} from "./utils/file-utils.js";
export {
	GLOB_PATTERNS,
	GREP_PATTERNS,
	READ_PATTERNS,
	SKILL_NAME_PATTERN,
	WRITE_PATTERNS,
	generateFindingId,
	isDocFile,
} from "./checks/helpers.js";
export { checkBinaryFiles } from "./checks/binary-files.js";
export { checkFileInventory } from "./checks/file-inventory.js";
export { checkHiddenFiles } from "./checks/hidden-files.js";
export { checkManifest } from "./checks/manifest.js";
export {
	GENERIC_PATTERNS as TRIGGER_GENERIC_PATTERNS,
	GENERIC_WORDS as TRIGGER_GENERIC_WORDS,
	SPECIFIC_INDICATORS as TRIGGER_SPECIFIC_INDICATORS,
	checkDescriptionSpecificity,
	checkGenericPatterns,
	checkKeywordBaiting,
	check_description_specificity,
	check_generic_patterns,
	check_keyword_baiting,
	getSpecificityScore as getTriggerSpecificityScore,
	get_specificity_score as get_trigger_specificity_score,
} from "./checks/trigger.js";
export { checkAllowedTools, checkAllowedToolsViolations } from "./checks/allowed-tools.js";
export { checkAnalyzability } from "./checks/analyzability.js";
export { ARCHIVE_RULE_IDS, checkArchives } from "./checks/archives.js";
export { checkAssets, checkAssetFiles } from "./checks/assets.js";
export { BYTECODE_RULE_IDS, checkBytecode } from "./checks/bytecode.js";
export {
	checkConsistency,
	checkDescriptionMismatch,
	manifestDeclaresNetwork,
	skillUsesNetwork,
} from "./checks/consistency.js";
export {
	checkExternalTools,
	checkHomoglyphAttacks,
	checkOfficeDocuments,
	checkPdfDocuments,
} from "./checks/external-tools.js";
export {
	compareScanResults,
	normalizeFindingTuple,
	normalizePathForParity,
	sortNormalizedTuples,
	tupleKey,
} from "./parity/index.js";
export { ContextExtractor, SkillScriptContext } from "./analysis/context-extractor.js";
export {
	CallSite,
	DataFlowNode,
	DataFlowNodeKind,
	FlowOperation,
	FunctionContext,
	SourcePosition,
	SourceRange,
	TaintLabel,
	TaintLabelKind,
} from "./analysis/ir.js";
export { NameResolver, Scope } from "./analysis/semantic/name-resolver.js";
export { Type, TypeAnalyzer, TypeKind } from "./analysis/semantic/type-analyzer.js";
export { PythonParser } from "./analysis/parser/python-parser.js";
export {
	TreeSitterSetup,
	type ParserSession,
	type SupportedTreeSitterLanguage,
} from "./analysis/parser/tree-sitter-setup.js";
export {
	CFGNode,
	ControlFlowGraph,
	DataFlowAnalyzer,
} from "./analysis/cfg/builder.js";
export {
	FlowPath,
	ForwardDataflowAnalysis,
	ForwardFlowFact,
	type FlowPathOptions,
	type ForwardFlowFactOptions,
} from "./analysis/dataflow/forward-analysis.js";
export {
	CallGraph,
	CallGraphAnalyzer,
	type ParameterFlowAcrossFiles,
} from "./analysis/interprocedural/call-graph.js";
export {
	CrossFileAnalyzer,
	CrossFileCorrelation,
	type CrossFileCorrelationOptions,
} from "./analysis/interprocedural/cross-file.js";
export {
	ShapeEnvironment,
	Taint,
	TaintShape,
	TaintStatus,
	type TaintOptions,
	type TaintShapeOptions,
} from "./analysis/taint/tracker.js";

export { SkillLoader, loadSkill } from "./core/loader.js";
export {
	AnalyzerFactory,
	buildAnalyzers,
	build_analyzers,
	buildCoreAnalyzers,
	build_core_analyzers,
	buildOptionalAnalyzers,
	build_optional_analyzers,
} from "./core/analyzer-factory.js";
export {
	SkillScanner,
	scanDirectory,
	scan_directory,
	scanSkill,
	scan_skill,
} from "./core/scanner.js";
export {
	CommandRisk,
	evaluateCommand,
	evaluate_command,
	parseCommand,
	parse_command,
} from "./core/command-safety.js";
export {
	SkillValidator,
	StructuralValidator,
	validateSkill,
	validateSkillOrRaise,
	ValidationErrorCode,
	ValidationResult,
	validationErrorCodeValues,
} from "./core/validator.js";
export { BaseAnalyzer } from "./core/analyzers/base.js";
export { BashTaintType, analyzeBashScript, analyze_bash_script } from "./core/analyzers/bash-taint.js";
export { BytecodeAnalyzer } from "./core/analyzers/bytecode.js";
export { BehavioralAnalyzer } from "./core/analyzers/behavioral.js";
export {
	AIDefenseAnalyzer,
	AI_DEFENSE_API_URL,
	DEFAULT_ENABLED_RULES,
} from "./core/analyzers/aidefense.js";
export { CrossSkillScanner } from "./core/analyzers/cross-skill.js";
export {
	LLMAnalyzer,
	LLMProvider,
	type LLMAnalyzerOptions,
	type SetEnrichmentContextOptions,
	SecurityError,
} from "./core/analyzers/llm/analyzer.js";
export {
	MetaAnalysisResult,
	MetaAnalyzer,
	applyMetaAnalysisToResults,
	apply_meta_analysis_to_results,
} from "./core/analyzers/meta.js";
export {
	PromptBuilder,
	type BuildThreatAnalysisPromptOptions,
	type PromptBudgetSkip,
} from "./core/analyzers/llm/prompt-builder.js";
export {
	ProviderConfig,
	type LlmRequestParams,
	type ProviderConfigOptions,
} from "./core/analyzers/llm/provider-config.js";
export {
	LLMRequestHandler,
	type LlmMessage,
	type LlmRequestHandlerOptions,
} from "./core/analyzers/llm/request-handler.js";
export { ResponseParser, type ParsedLlmResponse } from "./core/analyzers/llm/response-parser.js";
export {
	AlignmentLLMClient,
	AlignmentOrchestrator,
	AlignmentPromptBuilder,
	AlignmentResponseValidator,
	ThreatVulnerabilityClassifier,
} from "./core/analyzers/alignment/index.js";
export { PipelineAnalyzer, TaintType } from "./core/analyzers/pipeline.js";
export { StaticAnalyzer } from "./core/analyzers/static.js";
export { TriggerAnalyzer } from "./core/analyzers/trigger.js";
export { VirusTotalAnalyzer } from "./core/analyzers/virustotal.js";
export {
	AnalyzabilityReport,
	computeAnalyzability,
	FileAnalyzability,
} from "./core/analyzability.js";
export {
	ContentExtractor,
	ExtractionLimits,
	ExtractionResult,
} from "./core/extractors/content-extractor.js";
export {
	checkExtensionMismatch,
	detectMagic,
	detectMagicFromBytes,
	getExtensionFamily,
	MagicMatch,
} from "./core/file-magic.js";
export {
	applySeverityOverrides,
	dedupeFindings,
} from "./core/analyzers/static/deduplication.js";
export {
	extractReferencesFromContent,
	scanReferencedFiles,
} from "./core/analyzers/static/reference-scanner.js";
export {
	createFindingFromRuleMatch,
	runSignatureMatching,
} from "./core/analyzers/static/signature-matching.js";
export {
	createFindingsFromYaraMatch,
	runYaraMatching,
} from "./core/analyzers/static/yara-matching.js";

export {
	loadPresetPolicy,
	listPresetPolicies,
} from "./policy/presets.js";
export { ScanPolicy } from "./policy/scan-policy.js";
export {
	CredentialHarvestingConfig,
	DEFAULT_YARA_MODE,
	ToolChainingConfig,
	UnicodeStegConfig,
	YaraModeConfig,
	yaraModeValues,
} from "./policy/yara-modes.js";

export {
	RuleLoader,
	SecurityRule,
} from "./rules/patterns.js";
export {
	PackLoader,
	RuleDefinition,
	RulePack,
	RuleRegistry,
} from "./rules/rule-registry.js";
export { YaraScanner } from "./rules/yara-scanner.js";

export {
	AITECH_FRAMEWORK_MAPPINGS,
	AITECH_TAXONOMY,
	AISUBTECH_FRAMEWORK_MAPPINGS,
	AISUBTECH_TAXONOMY,
	getAisubtechFrameworkMappings,
	getAisubtechName,
	getAitechFrameworkMappings,
	getAitechName,
	getFrameworkMappings,
	getTaxonomySource,
	isValidAisubtech,
	isValidAitech,
	reloadTaxonomy,
	TAXONOMY_ENV_VAR,
	VALID_AISUBTECH_CODES,
	VALID_AITECH_CODES,
} from "./threats/taxonomy.js";

export {
	BEHAVIORAL_THREAT_MAPPING,
	configureThreatMappings,
	getThreatCategory,
	getThreatMappingSource,
	getThreatSeverity,
	LLM_THREAT_MAPPING,
	STATIC_THREAT_MAPPING,
	ThreatMapping,
	YARA_THREAT_MAPPING,
} from "./threats/threat-mapping.js";

export {
	Finding,
	findingAnalyzerValues,
	Report,
	ScanResult,
	SeveritySchema,
	severityValues,
	ThreatCategorySchema,
	threatCategoryValues,
	Skill,
	SkillFile,
	SkillManifest,
} from "./types/index.js";

export type {
	AnalyzerFailure,
	FindingAnalyzer,
	FindingOptions,
	PolicyPresetName,
	ReportOptions,
	ScanDirectoryOptions,
	ScanResultOptions,
	ScanSkillOptions,
	Severity,
	SkillContent,
	SkillContentFile,
	SkillFileOptions,
	SkillFileType,
	SkillManifestOptions,
	SkillOptions,
	SkillScannerConfig,
	ThreatCategory,
} from "./types/index.js";
export type {
	NormalizedTuple,
	NormalizeFindingOptions,
	ParityResult,
} from "./parity/index.js";

export type {
	RuleLoaderOptions,
	RuleMatch,
	SecurityRuleData,
} from "./rules/patterns.js";
export type {
	DiscoverPacksOptions,
	RuleDefinitionOptions,
	RulePackOptions,
} from "./rules/rule-registry.js";
export type {
	YaraRuleMatch,
	YaraRuleMetadata,
	YaraScannerOptions,
	YaraStringMatch,
} from "./rules/yara-scanner.js";
export type {
	CredentialHarvestingConfigOptions,
	ToolChainingConfigOptions,
	UnicodeStegConfigOptions,
	YaraModeConfigOptions,
} from "./policy/yara-modes.js";
export type {
	AnalyzersPolicy,
	AnalysisThresholdsPolicy,
	CommandSafetyPolicy,
	CredentialPolicy,
	FileClassificationPolicy,
	FileLimitsPolicy,
	FindingOutputPolicy,
	HiddenFilePolicy,
	LlmAnalysisPolicy,
	PipelinePolicy,
	RuleScopingPolicy,
	SeverityOverride,
	SensitiveFilesPolicy,
	ScanPolicyOptions,
} from "./policy/scan-policy.js";
export type { YaraMode } from "./policy/yara-modes.js";
export type {
	CommandContext,
	CommandVerdict,
} from "./core/command-safety.js";
export type {
	BashTaintFlow,
	TaintedVariable,
} from "./core/analyzers/bash-taint.js";
export type { BytecodeAnalyzerOptions } from "./core/analyzers/bytecode.js";
export type { BehavioralAnalyzerOptions } from "./core/analyzers/behavioral.js";
export type {
	AnalyzerFactoryOptions,
	BuildAnalyzersOptions,
	BuildCoreAnalyzersOptions,
	BuildOptionalAnalyzersOptions,
} from "./core/analyzer-factory.js";
export type {
	AIDefenseAnalyzerOptions,
	AIDefenseRule,
} from "./core/analyzers/aidefense.js";
export type { CrossSkillScannerOptions } from "./core/analyzers/cross-skill.js";
export type {
	AlignmentCheckResult,
	AlignmentLLMClientOptions,
	AlignmentOrchestratorOptions,
	AlignmentPromptBuilderOptions,
	ThreatVulnerabilityClassifierOptions,
} from "./core/analyzers/alignment/index.js";
export type {
	MetaAnalysisResultOptions,
	MetaAnalyzerOptions,
} from "./core/analyzers/meta.js";
export type {
	ScanDirectoryFunctionOptions,
	ScanSkillFunctionOptions,
	SkillScannerOptions,
} from "./core/scanner.js";
export type {
	CommandNode,
	PipelineAnalyzerOptions,
	PipelineChain,
} from "./core/analyzers/pipeline.js";
export type { StaticAnalyzerOptions } from "./core/analyzers/static.js";
export type { TriggerAnalyzerOptions } from "./core/analyzers/trigger.js";
export type { VirusTotalAnalyzerOptions } from "./core/analyzers/virustotal.js";
export type {
	AnalyzabilityReportOptions,
	FileAnalyzabilityOptions,
} from "./core/analyzability.js";
export type {
	ExtractionLimitsOptions,
	ExtractionResultOptions,
} from "./core/extractors/content-extractor.js";
export type { ExtensionMismatchResult } from "./core/file-magic.js";
export type { ReferenceScanOptions } from "./core/analyzers/static/reference-scanner.js";
export type { YaraMatchingOptions } from "./core/analyzers/static/yara-matching.js";
export type {
	SkillFunctionContext,
	SkillScriptContextOptions,
} from "./analysis/context-extractor.js";
export type {
	ClassAttributeInfo,
	FunctionInfo,
	PythonAst,
	PythonSecurityIndicators,
	ToolInference,
	ToolName,
} from "./analysis/parser/python-parser.js";

export type { ValidationError } from "./core/validator.js";
