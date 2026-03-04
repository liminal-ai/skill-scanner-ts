import type { PolicyPresetName } from "../types/config.js";
import { ScanPolicy } from "./scan-policy.js";

export function loadPresetPolicy(preset: PolicyPresetName): ScanPolicy {
	return ScanPolicy.fromPreset(preset);
}

export function listPresetPolicies(): PolicyPresetName[] {
	return ScanPolicy.presetNames() as PolicyPresetName[];
}
