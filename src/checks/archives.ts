import type { ScanPolicy } from "../policy/scan-policy.js";
import { ContentExtractor, ExtractionLimits } from "../core/extractors/content-extractor.js";
import type { Finding } from "../types/models.js";
import type { Skill } from "../types/skill.js";

export const ARCHIVE_RULE_IDS = [
	"ARCHIVE_EXTRACTION_FAILED",
	"ARCHIVE_NESTED_TOO_DEEP",
	"ARCHIVE_ZIP_BOMB",
	"ARCHIVE_PATH_TRAVERSAL",
	"OFFICE_VBA_MACRO",
	"OFFICE_EMBEDDED_OLE",
] as const;

export function checkArchives(skill: Skill, _policy: ScanPolicy): Finding[] {
	const extractor = new ContentExtractor(new ExtractionLimits());
	try {
		return extractor.extractSkillArchives(skill.files).findings;
	} finally {
		extractor.cleanup();
	}
}
