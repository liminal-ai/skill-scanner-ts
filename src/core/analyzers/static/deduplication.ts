import type { ScanPolicy } from "../../../policy/scan-policy.js";
import type { Finding } from "../../../types/models.js";

export function dedupeFindings(findings: Finding[], policy: ScanPolicy): Finding[] {
	if (!policy.ruleScoping.dedupeDuplicateFindings && !policy.findingOutput.dedupeExactFindings) {
		return findings;
	}

	const deduped: Finding[] = [];
	const seen = new Set<string>();

	for (const finding of findings) {
		const key = [
			finding.ruleId,
			finding.filePath ?? "",
			String(finding.lineNumber ?? 0),
			finding.snippet ?? "",
			String(finding.metadata.matched_pattern ?? ""),
			String(finding.metadata.matched_text ?? ""),
		].join("\u0001");
		if (seen.has(key)) {
			continue;
		}
		seen.add(key);
		deduped.push(finding);
	}

	return deduped;
}

export function applySeverityOverrides(findings: Finding[], policy: ScanPolicy): Finding[] {
	for (const finding of findings) {
		const overriddenSeverity = policy.getSeverityOverride(finding.ruleId);
		if (overriddenSeverity !== null) {
			finding.severity = overriddenSeverity;
		}
	}
	return findings;
}
