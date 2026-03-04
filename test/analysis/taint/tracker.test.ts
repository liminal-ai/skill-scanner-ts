import { describe, expect, test } from "vitest";

import { ShapeEnvironment, Taint, TaintShape, TaintStatus } from "../../../src/analysis/taint/tracker.js";

describe("Taint", () => {
	test("merges taint labels and preserves tainted status", () => {
		const parameterTaint = new Taint({
			status: TaintStatus.TAINTED,
			labels: ["param:payload"],
		});
		const envTaint = new Taint({
			status: TaintStatus.TAINTED,
			labels: ["source:env_var:API_KEY"],
		});

		expect(parameterTaint.isTainted()).toBe(true);
		const merged = parameterTaint.merge(envTaint);
		expect(merged.isTainted()).toBe(true);
		expect(merged.hasLabel("param:payload")).toBe(true);
		expect(merged.hasLabel("source:env_var:API_KEY")).toBe(true);
	});
});

describe("ShapeEnvironment", () => {
	test("tracks and merges variable taint state", () => {
		const env = new ShapeEnvironment();
		env.setTaint(
			"token",
			new Taint({
				status: TaintStatus.TAINTED,
				labels: ["param:token"],
			}),
		);

		expect(env.getTaint("token").isTainted()).toBe(true);
		expect(env.getTaint("token").hasLabel("param:token")).toBe(true);

		const copied = env.copy();
		copied.setTaint(
			"secret",
			new Taint({
				status: TaintStatus.TAINTED,
				labels: ["source:credential_file:.aws/credentials"],
			}),
		);

		const merged = env.merge(copied);
		expect(merged.getTaint("token").isTainted()).toBe(true);
		expect(merged.getTaint("secret").isTainted()).toBe(true);
	});
});

describe("TaintShape", () => {
	test("tracks object fields and array element taint", () => {
		const shape = new TaintShape();
		shape.setField(
			"apiKey",
			new Taint({
				status: TaintStatus.TAINTED,
				labels: ["source:env_var:API_KEY"],
			}),
		);
		shape.setElement(
			new Taint({
				status: TaintStatus.TAINTED,
				labels: ["param:records"],
			}),
		);

		expect(shape.getField("apiKey").isTainted()).toBe(true);
		expect(shape.getField("apiKey").hasLabel("source:env_var:API_KEY")).toBe(true);
		expect(shape.getElement().isTainted()).toBe(true);
		expect(shape.getElement().hasLabel("param:records")).toBe(true);
	});

	test("collapses deep shapes at max depth", () => {
		const collapsed = new TaintShape({ depth: TaintShape.MAX_DEPTH });
		collapsed.setField(
			"deep",
			new Taint({
				status: TaintStatus.TAINTED,
				labels: ["param:deep"],
			}),
		);

		expect(collapsed.getTaint().isTainted()).toBe(true);
	});
});
