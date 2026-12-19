"""Synthetic sources shared by the parser tests and the test engines (no registration here)."""

HELLO = {
    "python": b'print("hello")\n',
    "javascript": b'console.log("hello");\n',
    "typescript": b'const s: string = "hello";\nconsole.log(s);\n',
    "java": b'class A { public static void main(String[] a) { System.out.println("hello"); } }\n',
    "c": b'#include <stdio.h>\nint main(void) { printf("hello\\n"); return 0; }\n',
    "cpp": b'#include <iostream>\nint main() { std::cout << "hello"; return 0; }\n',
    "go": b'package main\nimport "fmt"\nfunc main() { fmt.Println("hello") }\n',
}
DEPTH = 10_000
NESTED = (b"(" * DEPTH + b")" * DEPTH, b"[" * DEPTH + b"]" * DEPTH, b"{" * DEPTH + b"}" * DEPTH)
