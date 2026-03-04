import type { Report, ScanResult } from "../types/models.js";

export interface JsonFormatterOptions {
	pretty?: boolean;
}

export function formatJsonReport(data: ScanResult | Report, options: JsonFormatterOptions = {}): string {
	const pretty = options.pretty ?? true;
	return JSON.stringify(data.toDict(), null, pretty ? 2 : undefined);
}
