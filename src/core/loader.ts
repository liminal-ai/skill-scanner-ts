import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";
import matter from "gray-matter";
import { basename, dirname, extname, join, relative, resolve } from "pathe";

import { SkillLoadError } from "../errors/index.js";
import { Skill, SkillFile, SkillManifest } from "../types/skill.js";
import { getFileType } from "../utils/file-utils.js";

export interface LoadSkillOptions {
	lenient?: boolean;
}

export interface SkillLoaderOptions {
	maxFileSizeMb?: number;
	maxFileSizeBytes?: number;
}

const KNOWN_THIRD_PARTY_MODULES = new Set([
	"requests",
	"numpy",
	"pandas",
	"flask",
	"django",
	"fastapi",
	"pydantic",
	"boto3",
	"httpx",
	"aiohttp",
	"celery",
	"sqlalchemy",
	"pytest",
	"click",
	"rich",
	"typer",
	"litellm",
	"openai",
	"anthropic",
]);

// Based on CPython 3.12 `sys.stdlib_module_names` from
// Python/stdlib_module_names.h, normalized to lowercase.
const KNOWN_PYTHON_STDLIB_MODULES = new Set([
	"__future__",
	"_abc",
	"_aix_support",
	"_ast",
	"_asyncio",
	"_bisect",
	"_blake2",
	"_bz2",
	"_codecs",
	"_codecs_cn",
	"_codecs_hk",
	"_codecs_iso2022",
	"_codecs_jp",
	"_codecs_kr",
	"_codecs_tw",
	"_collections",
	"_collections_abc",
	"_compat_pickle",
	"_compression",
	"_contextvars",
	"_crypt",
	"_csv",
	"_ctypes",
	"_curses",
	"_curses_panel",
	"_datetime",
	"_dbm",
	"_decimal",
	"_elementtree",
	"_frozen_importlib",
	"_frozen_importlib_external",
	"_functools",
	"_gdbm",
	"_hashlib",
	"_heapq",
	"_imp",
	"_io",
	"_json",
	"_locale",
	"_lsprof",
	"_lzma",
	"_markupbase",
	"_md5",
	"_msi",
	"_multibytecodec",
	"_multiprocessing",
	"_opcode",
	"_operator",
	"_osx_support",
	"_overlapped",
	"_pickle",
	"_posixshmem",
	"_posixsubprocess",
	"_py_abc",
	"_pydatetime",
	"_pydecimal",
	"_pyio",
	"_pylong",
	"_queue",
	"_random",
	"_scproxy",
	"_sha1",
	"_sha2",
	"_sha3",
	"_signal",
	"_sitebuiltins",
	"_socket",
	"_sqlite3",
	"_sre",
	"_ssl",
	"_stat",
	"_statistics",
	"_string",
	"_strptime",
	"_struct",
	"_symtable",
	"_thread",
	"_threading_local",
	"_tkinter",
	"_tokenize",
	"_tracemalloc",
	"_typing",
	"_uuid",
	"_warnings",
	"_weakref",
	"_weakrefset",
	"_winapi",
	"_zoneinfo",
	"abc",
	"aifc",
	"antigravity",
	"argparse",
	"array",
	"ast",
	"asyncio",
	"atexit",
	"audioop",
	"base64",
	"bdb",
	"binascii",
	"bisect",
	"builtins",
	"bz2",
	"calendar",
	"cgi",
	"cgitb",
	"chunk",
	"cmath",
	"cmd",
	"code",
	"codecs",
	"codeop",
	"collections",
	"colorsys",
	"compileall",
	"concurrent",
	"configparser",
	"contextlib",
	"contextvars",
	"copy",
	"copyreg",
	"cprofile",
	"crypt",
	"csv",
	"ctypes",
	"curses",
	"dataclasses",
	"datetime",
	"dbm",
	"decimal",
	"difflib",
	"dis",
	"doctest",
	"email",
	"encodings",
	"ensurepip",
	"enum",
	"errno",
	"faulthandler",
	"fcntl",
	"filecmp",
	"fileinput",
	"fnmatch",
	"fractions",
	"ftplib",
	"functools",
	"gc",
	"genericpath",
	"getopt",
	"getpass",
	"gettext",
	"glob",
	"graphlib",
	"grp",
	"gzip",
	"hashlib",
	"heapq",
	"hmac",
	"html",
	"http",
	"idlelib",
	"imaplib",
	"imghdr",
	"importlib",
	"inspect",
	"io",
	"ipaddress",
	"itertools",
	"json",
	"keyword",
	"lib2to3",
	"linecache",
	"locale",
	"logging",
	"lzma",
	"mailbox",
	"mailcap",
	"marshal",
	"math",
	"mimetypes",
	"mmap",
	"modulefinder",
	"msilib",
	"msvcrt",
	"multiprocessing",
	"netrc",
	"nis",
	"nntplib",
	"nt",
	"ntpath",
	"nturl2path",
	"numbers",
	"opcode",
	"operator",
	"optparse",
	"os",
	"ossaudiodev",
	"pathlib",
	"pdb",
	"pickle",
	"pickletools",
	"pipes",
	"pkgutil",
	"platform",
	"plistlib",
	"poplib",
	"posix",
	"posixpath",
	"pprint",
	"profile",
	"pstats",
	"pty",
	"pwd",
	"py_compile",
	"pyclbr",
	"pydoc",
	"pydoc_data",
	"pyexpat",
	"queue",
	"quopri",
	"random",
	"re",
	"readline",
	"reprlib",
	"resource",
	"rlcompleter",
	"runpy",
	"sched",
	"secrets",
	"select",
	"selectors",
	"shelve",
	"shlex",
	"shutil",
	"signal",
	"site",
	"smtplib",
	"sndhdr",
	"socket",
	"socketserver",
	"spwd",
	"sqlite3",
	"sre_compile",
	"sre_constants",
	"sre_parse",
	"ssl",
	"stat",
	"statistics",
	"string",
	"stringprep",
	"struct",
	"subprocess",
	"sunau",
	"symtable",
	"sys",
	"sysconfig",
	"syslog",
	"tabnanny",
	"tarfile",
	"telnetlib",
	"tempfile",
	"termios",
	"textwrap",
	"this",
	"threading",
	"time",
	"timeit",
	"tkinter",
	"token",
	"tokenize",
	"tomllib",
	"trace",
	"traceback",
	"tracemalloc",
	"tty",
	"turtle",
	"turtledemo",
	"types",
	"typing",
	"unicodedata",
	"unittest",
	"urllib",
	"uu",
	"uuid",
	"venv",
	"warnings",
	"wave",
	"weakref",
	"webbrowser",
	"winreg",
	"winsound",
	"wsgiref",
	"xdrlib",
	"xml",
	"xmlrpc",
	"zipapp",
	"zipfile",
	"zipimport",
	"zlib",
	"zoneinfo",
]);

function isPathWithin(candidatePath: string, rootPath: string): boolean {
	const relativePath = relative(rootPath, candidatePath);
	return relativePath === "" || (!relativePath.startsWith("..") && !isAbsolute(relativePath));
}

/**
 * Loads and parses Agent Skill packages.
 */
export class SkillLoader {
	public readonly maxFileSizeBytes: number;

	constructor(options: SkillLoaderOptions = {}) {
		const maxFileSizeMb = options.maxFileSizeMb ?? 10;
		this.maxFileSizeBytes = options.maxFileSizeBytes ?? maxFileSizeMb * 1024 * 1024;
	}

	public loadSkill(skillDirectory: string, options: LoadSkillOptions = {}): Skill {
		const normalizedSkillDirectory = resolve(skillDirectory);
		if (!existsSync(normalizedSkillDirectory)) {
			throw new SkillLoadError(`Skill directory does not exist: ${normalizedSkillDirectory}`);
		}

		if (!lstatSync(normalizedSkillDirectory).isDirectory()) {
			throw new SkillLoadError(`Path is not a directory: ${normalizedSkillDirectory}`);
		}

		const skillMdPath = join(normalizedSkillDirectory, "SKILL.md");
		if (!existsSync(skillMdPath)) {
			throw new SkillLoadError(`SKILL.md not found in ${normalizedSkillDirectory}`);
		}

		const [manifest, instructionBody] = this._parseSkillMd(skillMdPath, options);
		const files = this._discoverFiles(normalizedSkillDirectory);
		const referencedFiles = this._extractReferencedFiles(instructionBody);

		return new Skill({
			directory: normalizedSkillDirectory,
			manifest,
			skillMdPath,
			instructionBody,
			files,
			referencedFiles,
		});
	}

	public _parseSkillMd(skillMdPath: string, options: LoadSkillOptions = {}): [SkillManifest, string] {
		let content: string;
		try {
			content = readFileSync(skillMdPath, "utf-8");
		} catch (error) {
			throw new SkillLoadError(`Failed to read SKILL.md: ${String(error)}`);
		}

		let metadata: Record<string, unknown> = {};
		let body = content;
		try {
			const post = matter(content);
			metadata = (post.data as Record<string, unknown>) ?? {};
			body = post.content;
		} catch (error) {
			if (!options.lenient) {
				throw new SkillLoadError(`Failed to parse YAML frontmatter: ${String(error)}`);
			}
		}

		if (!Object.hasOwn(metadata, "name")) {
			if (options.lenient) {
				metadata.name = basename(dirname(skillMdPath));
			} else {
				throw new SkillLoadError("SKILL.md missing required field: name");
			}
		}

		if (!Object.hasOwn(metadata, "description")) {
			if (options.lenient) {
				metadata.description = "(no description)";
			} else {
				throw new SkillLoadError("SKILL.md missing required field: description");
			}
		}

		let metadataField: Record<string, unknown> | null = null;
		const explicitMetadata = metadata.metadata;
		if (explicitMetadata && typeof explicitMetadata === "object" && !Array.isArray(explicitMetadata)) {
			metadataField = explicitMetadata as Record<string, unknown>;
		} else {
			const knownFields = new Set([
				"name",
				"description",
				"license",
				"compatibility",
				"allowed-tools",
				"allowed_tools",
				"metadata",
				"disable-model-invocation",
				"disable_model_invocation",
			]);
			const extraFields: Record<string, unknown> = {};
			for (const [key, value] of Object.entries(metadata)) {
				if (!knownFields.has(key)) {
					extraFields[key] = value;
				}
			}
			metadataField = Object.keys(extraFields).length > 0 ? extraFields : null;
		}

		let disableModelInvocation = metadata["disable-model-invocation"];
		if (disableModelInvocation === null || disableModelInvocation === undefined) {
			disableModelInvocation = metadata.disable_model_invocation ?? false;
		}

		const rawName = metadata.name;
		const name = typeof rawName === "string" ? rawName : String(rawName);
		const rawDescription = metadata.description;
		const description = typeof rawDescription === "string" ? rawDescription : String(rawDescription);

		const manifest = new SkillManifest({
			name,
			description,
			license: (metadata.license as string | null | undefined) ?? null,
			compatibility: (metadata.compatibility as string | null | undefined) ?? null,
			allowedTools:
				(metadata["allowed-tools"] as string | string[] | null | undefined) ??
				(metadata.allowed_tools as string | string[] | null | undefined) ??
				null,
			metadata: metadataField,
			disableModelInvocation: Boolean(disableModelInvocation),
		});

		return [manifest, body];
	}

	public _discoverFiles(skillDirectory: string): SkillFile[] {
		const files: SkillFile[] = [];
		const normalizedSkillDirectory = resolve(skillDirectory);
		const skillRootReal = realpathSync(normalizedSkillDirectory);

		const stack = [normalizedSkillDirectory];
		const discoveredPaths: string[] = [];
		while (stack.length > 0) {
			const currentDirectory = stack.pop();
			if (!currentDirectory) {
				continue;
			}

			try {
				const entries = readdirSync(currentDirectory, { withFileTypes: true });
				for (const entry of entries) {
					const entryPath = join(currentDirectory, entry.name);
					if (entry.isSymbolicLink()) {
						continue;
					}

					if (entry.isDirectory()) {
						stack.push(entryPath);
						continue;
					}

					if (entry.isFile()) {
						discoveredPaths.push(entryPath);
					}
				}
			} catch {}
		}

		for (const discoveredPath of discoveredPaths.sort()) {
			let resolvedPath: string;
			try {
				resolvedPath = realpathSync(discoveredPath);
				if (!isPathWithin(resolvedPath, skillRootReal)) {
					continue;
				}
			} catch {
				continue;
			}

			const relativePath = relative(normalizedSkillDirectory, discoveredPath);
			const relativeParts = relativePath.split("/");
			if (relativeParts.includes(".git")) {
				continue;
			}

			let fileType = getFileType(discoveredPath);
			const sizeBytes = statSync(discoveredPath).size;
			let content: string | null = null;

			if (sizeBytes < this.maxFileSizeBytes && fileType !== "binary") {
				try {
					content = readFileSync(discoveredPath, "utf-8");
				} catch {
					fileType = "binary";
				}
			}

			files.push(
				new SkillFile({
					path: discoveredPath,
					relativePath,
					fileType,
					content,
					sizeBytes,
				}),
			);
		}

		return files;
	}

	public _extractReferencedFiles(instructionBody: string): string[] {
		const references: string[] = [];

		for (const match of instructionBody.matchAll(/\[([^\]]+)\]\(([^)]+)\)/g)) {
			const link = match[2] ?? "";
			if (
				!link.startsWith("http://") &&
				!link.startsWith("https://") &&
				!link.startsWith("ftp://") &&
				!link.startsWith("#")
			) {
				references.push(link);
			}
		}

		for (const match of instructionBody.matchAll(
			/(?:see|refer to|check|read)\s+[`'"]([A-Za-z0-9_\-./]+\.(?:md|py|sh|txt))[`'"]/gi,
		)) {
			const fileReference = match[1];
			if (fileReference) {
				references.push(fileReference);
			}
		}

		for (const match of instructionBody.matchAll(/(?:run|execute|invoke)\s+([A-Za-z0-9_\-./]+\.(?:py|sh))/gi)) {
			const scriptReference = match[1];
			if (scriptReference) {
				references.push(scriptReference);
			}
		}

		for (const match of instructionBody.matchAll(/@reference:\s*([A-Za-z0-9_\-./]+)/gi)) {
			const directiveReference = match[1];
			if (directiveReference) {
				references.push(directiveReference);
			}
		}

		for (const match of instructionBody.matchAll(
			/(?:include|import|load):\s*([A-Za-z0-9_\-./]+\.(?:md|py|sh|txt|yaml|json))/gi,
		)) {
			const includeReference = match[1];
			if (includeReference) {
				references.push(includeReference);
			}
		}

		const skipModules = new Set([...KNOWN_THIRD_PARTY_MODULES, ...KNOWN_PYTHON_STDLIB_MODULES]);
		for (const match of instructionBody.matchAll(/(?:from|import)\s+([A-Za-z0-9_]+)\s/g)) {
			const moduleReference = match[1];
			if (moduleReference && !skipModules.has(moduleReference.toLowerCase())) {
				references.push(`${moduleReference}.py`);
			}
		}

		for (const match of instructionBody.matchAll(/(?:references|assets|templates)\/([A-Za-z0-9_\-./]+)/g)) {
			const assetPattern = match[1];
			if (assetPattern) {
				references.push(`references/${assetPattern}`);
				references.push(`assets/${assetPattern}`);
				references.push(`templates/${assetPattern}`);
			}
		}

		return Array.from(new Set(references));
	}

	public extractReferencesFromFile(filePath: string, content: string): string[] {
		const references: string[] = [];
		const suffix = extname(filePath).toLowerCase();

		if (suffix === ".md" || suffix === ".markdown") {
			references.push(...this._extractReferencedFiles(content));
		} else if (suffix === ".py") {
			const skipModules = new Set([...KNOWN_THIRD_PARTY_MODULES, ...KNOWN_PYTHON_STDLIB_MODULES]);

			for (const match of content.matchAll(/^from\s+([A-Za-z0-9_.]+)\s+import/gm)) {
				const importPath = match[1];
				const topModule = importPath?.split(".")[0];
				if (topModule && !skipModules.has(topModule.toLowerCase())) {
					references.push(`${topModule}.py`);
				}
			}

			for (const match of content.matchAll(/^from\s+\.([A-Za-z0-9_.]*)\s+import/gm)) {
				const relativeImport = match[1];
				if (relativeImport) {
					references.push(`${relativeImport}.py`);
				}
			}
		} else if (suffix === ".sh" || suffix === ".bash") {
			for (const match of content.matchAll(/(?:source|\.)\s+([A-Za-z0-9_\-./]+\.(?:sh|bash))/g)) {
				const sourceReference = match[1];
				if (sourceReference) {
					references.push(sourceReference);
				}
			}
		}

		return Array.from(new Set(references));
	}
}

export function loadSkill(skillDirectory: string, options: LoadSkillOptions & SkillLoaderOptions = {}): Skill {
	const loader = new SkillLoader(options);
	return loader.loadSkill(skillDirectory, options);
}
