"""File suffixes the codebase engine analyses, by parsers.py language name. The one table for
both the engine (engines/codebase/files.py builds its FileKind map from it) and intake
(detect.py types a zip holding any of them as a repository). It lives here, not under
tervon.engines, so intake can use it without importing the engines and their parsers."""

SOURCE_LANGUAGES: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".go": "go",
    ".php": "php",
    ".rb": "ruby",
    ".rs": "rust",
}  # .tsx is not wired in (needs the TSX grammar): it stays "other"
