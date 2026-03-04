import { describe, expect, test } from "vitest";

import { ResponseParser } from "../../../../src/core/analyzers/llm/response-parser.js";

describe("ResponseParser", () => {
	test("parses direct JSON", () => {
		const parser = new ResponseParser();
		const response = '{"findings":[],"overall_assessment":"safe","primary_threats":[]}';

		const parsed = parser.parse(response);

		expect(parsed).toMatchObject({
			findings: [],
			overall_assessment: "safe",
			primary_threats: [],
		});
	});

	test("parses JSON in markdown code fences", () => {
		const parser = new ResponseParser();
		const response = `Analysis:
\`\`\`json
{"findings":[{"severity":"HIGH"}],"overall_assessment":"unsafe","primary_threats":[]}
\`\`\``;

		const parsed = parser.parse(response);

		expect(parsed).toMatchObject({
			overall_assessment: "unsafe",
		});
		expect(parsed.findings).toHaveLength(1);
	});

	test("parses JSON with surrounding text", () => {
		const parser = new ResponseParser();
		const response = 'Preamble {"findings":[],"overall_assessment":"safe","primary_threats":[]} trailing';

		const parsed = parser.parse(response);

		expect(parsed).toMatchObject({
			overall_assessment: "safe",
		});
	});

	test("throws on empty content", () => {
		const parser = new ResponseParser();

		expect(() => parser.parse("")).toThrow(/Empty response/i);
	});

	test("throws on malformed JSON", () => {
		const parser = new ResponseParser();

		expect(() => parser.parse("This is not JSON")).toThrow(/Could not parse JSON/i);
	});

	test("static parse delegates same behavior", () => {
		const response = '{"findings":[],"overall_assessment":"safe","primary_threats":[]}';

		const parsed = ResponseParser.parse(response);

		expect(parsed).toMatchObject({
			overall_assessment: "safe",
		});
	});
});
