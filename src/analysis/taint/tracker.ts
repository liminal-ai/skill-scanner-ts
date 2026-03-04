export enum TaintStatus {
	TAINTED = "tainted",
	UNTAINTED = "untainted",
	UNKNOWN = "unknown",
}

export interface TaintOptions {
	status?: TaintStatus;
	labels?: Iterable<string>;
}

export class Taint {
	public status: TaintStatus;
	public labels: Set<string>;

	constructor(options: TaintOptions = {}) {
		this.status = options.status ?? TaintStatus.UNTAINTED;
		this.labels = new Set(options.labels ?? []);
	}

	public isTainted(): boolean {
		return this.status === TaintStatus.TAINTED;
	}

	public addLabel(label: string): void {
		this.labels.add(label);
	}

	public hasLabel(label: string): boolean {
		return this.labels.has(label);
	}

	public merge(other: Taint): Taint {
		if (!this.isTainted() && !other.isTainted()) {
			return new Taint({
				status: TaintStatus.UNTAINTED,
			});
		}

		return new Taint({
			status: TaintStatus.TAINTED,
			labels: new Set([...this.labels, ...other.labels]),
		});
	}

	public copy(): Taint {
		return new Taint({
			status: this.status,
			labels: new Set(this.labels),
		});
	}
}

export class ShapeEnvironment {
	public readonly shapes: Map<string, TaintShape>;

	constructor() {
		this.shapes = new Map();
	}

	public get(varName: string): TaintShape {
		const existing = this.shapes.get(varName);
		if (existing !== undefined) {
			return existing;
		}

		const created = new TaintShape();
		this.shapes.set(varName, created);
		return created;
	}

	public setTaint(varName: string, taint: Taint): void {
		this.get(varName).setTaint(taint);
	}

	public getTaint(varName: string): Taint {
		const shape = this.shapes.get(varName);
		if (shape !== undefined) {
			return shape.getTaint();
		}
		return new Taint({
			status: TaintStatus.UNTAINTED,
		});
	}

	public copy(): ShapeEnvironment {
		const newEnv = new ShapeEnvironment();
		for (const [varName, shape] of this.shapes) {
			newEnv.shapes.set(varName, shape.copy());
		}
		return newEnv;
	}

	public merge(other: ShapeEnvironment): ShapeEnvironment {
		const merged = new ShapeEnvironment();
		const allVars = new Set([...this.shapes.keys(), ...other.shapes.keys()]);

		for (const varName of allVars) {
			const thisTaint = this.getTaint(varName);
			const otherTaint = other.getTaint(varName);
			merged.setTaint(varName, thisTaint.merge(otherTaint));
		}

		return merged;
	}
}

export interface TaintShapeOptions {
	taint?: Taint;
	depth?: number;
}

export class TaintShape {
	public static readonly MAX_DEPTH = 3;

	public scalarTaint: Taint;
	public fields: Map<string, TaintShape>;
	public elementShape: TaintShape | null;
	public isObject: boolean;
	public isArray: boolean;
	public depth: number;
	public collapsed: boolean;

	constructor(options: TaintShapeOptions = {}) {
		this.scalarTaint = options.taint ?? new Taint();
		this.fields = new Map();
		this.elementShape = null;
		this.isObject = false;
		this.isArray = false;
		this.depth = options.depth ?? 0;
		this.collapsed = this.depth >= TaintShape.MAX_DEPTH;
	}

	public getTaint(): Taint {
		return this.scalarTaint;
	}

	public setTaint(taint: Taint): void {
		this.scalarTaint = taint;
	}

	public getField(field: string): Taint {
		if (this.scalarTaint.isTainted()) {
			return this.scalarTaint;
		}

		const fieldShape = this.fields.get(field);
		if (fieldShape !== undefined) {
			return fieldShape.getTaint();
		}

		return new Taint({
			status: TaintStatus.UNTAINTED,
		});
	}

	public setField(field: string, taint: Taint): void {
		if (this.collapsed) {
			this.scalarTaint = this.scalarTaint.merge(taint);
			return;
		}

		this.isObject = true;
		const fieldShape = this.fields.get(field);
		if (fieldShape === undefined) {
			const created = new TaintShape({
				depth: this.depth + 1,
			});
			created.setTaint(taint);
			this.fields.set(field, created);
			return;
		}
		fieldShape.setTaint(taint);
	}

	public getElement(): Taint {
		if (this.scalarTaint.isTainted()) {
			return this.scalarTaint;
		}

		if (this.elementShape !== null) {
			return this.elementShape.getTaint();
		}

		return new Taint({
			status: TaintStatus.UNTAINTED,
		});
	}

	public setElement(taint: Taint): void {
		if (this.collapsed) {
			this.scalarTaint = this.scalarTaint.merge(taint);
			return;
		}

		this.isArray = true;
		if (this.elementShape === null) {
			this.elementShape = new TaintShape({
				depth: this.depth + 1,
			});
		}
		this.elementShape.setTaint(taint);
	}

	public copy(): TaintShape {
		const newShape = new TaintShape({
			taint: this.scalarTaint.copy(),
			depth: this.depth,
		});
		newShape.isObject = this.isObject;
		newShape.isArray = this.isArray;
		newShape.collapsed = this.collapsed;

		for (const [fieldName, shape] of this.fields) {
			newShape.fields.set(fieldName, shape.copy());
		}

		if (this.elementShape !== null) {
			newShape.elementShape = this.elementShape.copy();
		}

		return newShape;
	}
}
