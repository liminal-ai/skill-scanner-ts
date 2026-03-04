/**
 * Error hierarchy for skill-scanner.
 */

export class SkillScannerError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "SkillScannerError";
	}
}

export class SkillLoadError extends SkillScannerError {
	constructor(message: string) {
		super(message);
		this.name = "SkillLoadError";
	}
}

export class SkillAnalysisError extends SkillScannerError {
	constructor(message: string) {
		super(message);
		this.name = "SkillAnalysisError";
	}
}

export class SkillValidationError extends SkillScannerError {
	constructor(message: string) {
		super(message);
		this.name = "SkillValidationError";
	}
}

export class ConfigurationError extends SkillScannerError {
	constructor(message: string) {
		super(message);
		this.name = "ConfigurationError";
	}
}

export class NotImplementedError extends SkillScannerError {
	public readonly operation: string;

	constructor(operation: string) {
		super(`${operation} is not implemented`);
		this.name = "NotImplementedError";
		this.operation = operation;
	}
}
