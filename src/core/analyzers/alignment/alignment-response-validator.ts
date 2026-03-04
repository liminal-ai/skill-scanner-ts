export class AlignmentResponseValidator {
	public validate(_response: string): Record<string, unknown> | null {
		if (_response.trim().length === 0) {
			return null;
		}

		try {
			const data = JSON.parse(_response);
			if (!isRecord(data)) {
				return null;
			}
			return this._hasRequiredFields(data) ? data : null;
		} catch {
			return this._extractJsonFromMarkdown(_response);
		}
	}

	public _hasRequiredFields(_data: Record<string, unknown>): boolean {
		if (!("mismatch_detected" in _data)) {
			return false;
		}

		if (_data.mismatch_detected) {
			return "confidence" in _data && "summary" in _data;
		}

		return true;
	}

	public _has_required_fields(_data: Record<string, unknown>): boolean {
		return this._hasRequiredFields(_data);
	}

	public _extractJsonFromMarkdown(_response: string): Record<string, unknown> | null {
		try {
			let jsonString = "";
			const jsonFenceMatch = /```json\s*([\s\S]*?)```/iu.exec(_response);
			if (jsonFenceMatch?.[1]) {
				jsonString = jsonFenceMatch[1].trim();
			} else {
				const fenceMatch = /```\s*([\s\S]*?)```/u.exec(_response);
				if (!fenceMatch?.[1]) {
					return null;
				}
				jsonString = fenceMatch[1].trim();
			}

			const parsed = JSON.parse(jsonString);
			if (!isRecord(parsed)) {
				return null;
			}
			return this._hasRequiredFields(parsed) ? parsed : null;
		} catch {
			return null;
		}
	}

	public _extract_json_from_markdown(_response: string): Record<string, unknown> | null {
		return this._extractJsonFromMarkdown(_response);
	}
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}
