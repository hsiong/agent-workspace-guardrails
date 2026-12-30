#!/usr/bin/env python3
"""PreToolUse hook shared by Claude Code, Codex and agy: deny reading files named .env.*

It stops direct reads and careless recursive searches. It is a guardrail, not a sandbox: a script that opens
such a file by itself is not visible here.

Policy: backend code may load .env.* inside its own process while running or under test, and the agent may start
such processes; printing any concrete value (terminal, logs, exceptions, test output) is forbidden, so that no
model ever sees it.
"""

import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys

REASON = ("全局规定禁止读取 .env.* 文件（包括 .env.example），该操作已被拦截，不要换别的方式读取。"
	"允许：后端代码在运行和测试时可以在进程内部加载 .env.*，可以照常启动服务或运行测试。"
	"禁止：把其中的具体值打印到终端、日志、异常或测试输出，以免大模型读取到具体值；排查时只输出配置项名称、是否已配置或脱敏结果。"
	"递归搜索请排除它们：grep 加 --exclude='.env.*'，rg 加 -g '!.env.*'，find 加 ! -name '.env.*'，"
	"git grep 加 ':(exclude,glob)**/.env.*'。确实需要其中的内容时，请用户自己提供。")
# Followed by a name, a wildcard or a brace list; words such as process.env.NAME do not count.
ENV_PATH = re.compile(r"(?<![\w)\]])\.env(?:\.[^\s/'\"`;|&)]|[*?\[{])")
SAMPLES = (".env.dev", ".env.prod", ".env.local", ".env.example")
# Programs that only name, create or change files without printing what is inside.
NAME_ONLY = {"echo", "printf", "ls", "test", "[", "[[", "touch", "stat", "mkdir", "rm", "rmdir", "chmod", "chown", "realpath",
	"readlink", "dirname", "basename", "export", "unset", "tree", "du", "true", "false", "exit", "pwd", "which", "type", "kill", "sleep"}
GIT_NAME_ONLY = {"add", "status", "commit", "check-ignore", "rm", "ls-files", "restore", "reset", "tag", "push", "fetch"}
PATTERN_FIRST = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "gawk", "jq", "perl"}
PATTERN_OPTIONS = {"-e", "--regexp", "--expression"}
VALUE_OPTIONS = {"-A", "-B", "-C", "-m", "--max-count", "--include", "--exclude", "--exclude-dir", "-g", "--glob", "-t", "-T"}
INTERPRETERS = re.compile(r"^(python[\d.]*|node|ruby|perl|bash|sh|zsh|dash|php)$")
SHELLS = {"bash", "sh", "zsh", "dash", "eval"}
WRAPPERS = {"sudo", "env", "nohup", "time", "timeout", "nice", "setsid", "stdbuf", "command", "exec", "builtin",
	"then", "do", "else", "elif", "if", "while", "until", "!", "{"}
ASSIGNMENT = re.compile(r"^([A-Za-z_]\w*)=(.*)$", re.DOTALL)
SKIPPED_DIRS = {".git", "node_modules", ".venv", "__pycache__"}


class Denied(Exception):
	"""Raised as soon as one part of the call would read a protected file."""


def is_env(text: str) -> bool:
	"""Tell whether a path or glob can name a .env.* file."""
	if ENV_PATH.search(text):
		return True
	name = text.rstrip("/").rsplit("/", 1)[-1]
	return name.startswith(".") and any(char in name for char in "*?[") and any(fnmatch.fnmatch(item, name) for item in SAMPLES)


def is_prose(text: str) -> bool:
	"""Tell a sentence that mentions a file name from a path; a path with spaces still ends with the file name."""
	words = text.split()
	return len(words) > 1 and not is_env(words[-1])


def tree_has_env(path: str) -> bool:
	"""Look for .env.* files below a directory; an unusually large tree counts as containing one."""
	if os.path.isfile(path):
		return is_env(os.path.basename(path))
	for count, (_, folders, files) in enumerate(os.walk(path)):
		if any(name.startswith(".env.") for name in files):
			return True
		if count > 20000:
			return True
		folders[:] = [name for name in folders if name not in SKIPPED_DIRS]
	return False


def split_heredocs(command: str) -> tuple[str, list[tuple[str, str]]]:
	"""Take heredoc bodies out of a command; return the rest and (opening line, body) pairs."""
	kept, bodies, lines = [], [], command.split("\n")
	index = 0
	while index < len(lines):
		line = lines[index]
		index += 1
		marks = re.findall(r"(?<!<)<<-?\s*(['\"]?)([A-Za-z_]\w*)\1", line)
		kept.append(re.sub(r"(?<!<)<<-?\s*(['\"]?)[A-Za-z_]\w*\1", " ", line))
		for _, word in marks:
			body = []
			while index < len(lines) and lines[index].strip() != word:
				body.append(lines[index])
				index += 1
			index += 1
			bodies.append((line, "\n".join(body)))
	return "\n".join(kept), bodies


def tokenize(command: str) -> list[str]:
	"""Split a command into words and operators; newlines outside quotes separate commands."""
	lexer = shlex.shlex(command.replace("\\\n", " "), posix=True, punctuation_chars=";&|()<>\n")
	lexer.whitespace, lexer.whitespace_split, lexer.commenters = " \t\r", True, ""
	return list(lexer)


def inner_commands(command: str) -> list[str]:
	"""Return the commands inside $(...) and backticks, except those in single quotes."""
	text = re.sub(r"'[^']*'", "''", command)
	found = re.findall(r"`([^`]*)`", text)
	for match in re.finditer(r"\$\(", text):
		depth, end = 1, match.end()
		while end < len(text) and depth:
			depth += {"(": 1, ")": -1}.get(text[end], 0)
			end += 1
		found.append(text[match.end():end - 1])
	return found


def git_lists_env(cwd: str, pathspecs: list[str]) -> bool:
	"""Ask git which tracked files a pathspec covers."""
	result = subprocess.run(["git", "ls-files", "--", *pathspecs], cwd=cwd, capture_output=True, text=True, timeout=5)
	return any(os.path.basename(name).startswith(".env.") for name in result.stdout.splitlines())


def check_search(program: str, args: list[str], cwd: str) -> None:
	"""Deny a recursive grep or an rg over hidden files that reaches a protected file."""
	flags = [item for item in args if item.startswith("-")]
	short = "".join(item[1:] for item in flags if not item.startswith("--"))
	if program == "rg":
		recursive = "--hidden" in flags or "--no-ignore" in flags and "--hidden" in flags or "." in short or short.count("u") >= 2
		if any(is_env(item) and "!" in item for item in args):
			return
	else:
		recursive = "r" in short or "R" in short or any(item in ("--recursive", "--dereference-recursive") for item in flags)
		excluded = [item.split("=", 1)[1] for item in args if item.startswith("--exclude=")]
		excluded += [args[i + 1] for i, item in enumerate(args[:-1]) if item == "--exclude"]
		if any(all(fnmatch.fnmatch(name, item) for name in SAMPLES) for item in excluded):
			return
		included = [item.split("=", 1)[1] for item in args if item.startswith("--include=")]
		included += [args[i + 1] for i, item in enumerate(args[:-1]) if item == "--include"]
		if included and not any(fnmatch.fnmatch(name, item) for name in SAMPLES for item in included):
			return
	if recursive:
		targets = operands(program, args) or ["."]
		if any(tree_has_env(os.path.join(cwd, os.path.expanduser(item))) for item in targets):
			raise Denied


def operands(program: str, args: list[str]) -> list[str]:
	"""Return the file operands, leaving out options, their values and the search pattern or script."""
	files, has_pattern, skip = [], program not in PATTERN_FIRST, ""
	for item in args:
		if skip:
			skip = ""
			continue
		if item in PATTERN_OPTIONS:
			has_pattern, skip = True, item
		elif item in VALUE_OPTIONS and program in PATTERN_FIRST:
			skip = item
		elif item.startswith("-") and item != "-" and program in PATTERN_FIRST and not item.startswith("--file") and item != "-f":
			continue
		elif not has_pattern and item != "-f":
			has_pattern = True
		else:
			files.append(item)
	return files


def find_reaches_env(args: list[str], cwd: str) -> bool:
	"""Tell whether a find command lists protected files."""
	names = []
	for index, item in enumerate(args[:-1]):
		if item in ("-name", "-iname", "-path", "-wholename"):
			if index and args[index - 1] in ("!", "-not"):
				if is_env(args[index + 1]):
					return False
			else:
				names.append(args[index + 1].rsplit("/", 1)[-1])
	if names and not any(fnmatch.fnmatch(sample, name) for sample in SAMPLES for name in names):
		return False
	roots = []
	for item in args:
		if item.startswith("-") or item in ("!", "("):
			break
		roots.append(item)
	return any(tree_has_env(os.path.join(cwd, os.path.expanduser(item))) for item in roots or ["."])


def strip_wrappers(words: list[str]) -> list[str]:
	"""Drop leading assignments, shell keywords and wrappers such as sudo or timeout."""
	while words:
		if ASSIGNMENT.match(words[0]):
			words = words[1:]
		elif words[0] in WRAPPERS:
			words = words[1:]
			while words and (words[0].startswith("-") or re.fullmatch(r"\d+[smhd]?", words[0])):
				words = words[1:]
		else:
			break
	return words


def check_simple(words: list[str], cwd: str, listing: list[str], depth: int) -> None:
	"""Check one simple command; listing is the find or git ls-files command piped into it."""
	words = strip_wrappers(words)
	if not words:
		return
	program, args = os.path.basename(words[0]), words[1:]
	if program == "xargs":
		while args and args[0].startswith("-"):
			args = args[2:] if args[0] in ("-I", "-n", "-P", "-d", "-L") else args[1:]
		reader = os.path.basename(args[0]) if args else "echo"
		if listing and reader not in NAME_ONLY and not (reader == "git" and args[1:2] and args[1] in GIT_NAME_ONLY):
			source = os.path.basename(listing[0])
			if source == "find" and find_reaches_env(listing[1:], cwd):
				raise Denied
			if source == "git" and "ls-files" in listing:
				specs = [item for item in listing[listing.index("ls-files") + 1:] if not item.startswith("-")]
				if git_lists_env(cwd, specs):
					raise Denied
		check_simple(args, cwd, [], depth)
		return
	if program in NAME_ONLY or program == "for":
		return
	if program in SHELLS:
		inline = args if program == "eval" else [args[i + 1] for i, item in enumerate(args[:-1]) if re.fullmatch(r"-\w*c", item)]
		for item in inline:
			check_command(item, cwd, depth + 1)
		if inline:
			return
	if program == "git":
		while args and args[0].startswith("-"):
			if args[0] == "-C" and len(args) > 1:
				cwd = os.path.join(cwd, os.path.expanduser(args[1]))
			args = args[2:] if args[0] in ("-C", "-c") else args[1:]
		if not args or args[0] in GIT_NAME_ONLY:
			return
		if args[0] == "grep":
			specs = args[args.index("--") + 1:] if "--" in args else operands("grep", args[1:])
			if git_lists_env(cwd, specs):
				raise Denied
			return
		if any(is_env(item) for item in args[1:] if not item.startswith((":!", ":(exclude", ":^"))):
			raise Denied
		return
	if program == "find":
		if any(item in ("-exec", "-execdir", "-ok") for item in args):
			start = next(i for i, item in enumerate(args) if item in ("-exec", "-execdir", "-ok"))
			if os.path.basename((args[start + 1:] or ["echo"])[0]) not in NAME_ONLY and find_reaches_env(args, cwd):
				raise Denied
		return
	if program in ("grep", "egrep", "fgrep", "rg", "ag"):
		check_search(program, args, cwd)
	is_code = INTERPRETERS.match(program)
	if any(is_env(item) and (is_code or not is_prose(item)) for item in operands(program, args)):
		raise Denied


def check_command(command: str, cwd: str, depth: int = 0) -> None:
	"""Check every simple command of a shell command line."""
	if depth > 4:
		return
	text, heredocs = split_heredocs(command)
	for opening, body in heredocs:
		# A heredoc is code only when an interpreter reads its script from stdin; elsewhere it is plain data.
		head = strip_wrappers(re.split(r"[;&|]\s*", opening.split("<<")[0])[-1].split())
		if head and INTERPRETERS.match(os.path.basename(head[0])) and not [i for i in head[1:] if not i.startswith("-")]:
			if os.path.basename(head[0]) in SHELLS:
				check_command(body, cwd, depth + 1)
			elif ENV_PATH.search(body):
				raise Denied
	for inner in inner_commands(text):
		check_command(inner, cwd, depth + 1)
	try:
		tokens = tokenize(text)
	except ValueError:
		if ENV_PATH.search(text):
			raise Denied
		return
	variables: dict[str, str] = {}
	words: list[str] = []
	listing: list[str] = []
	redirect = ""
	for token in [*tokens, ";"]:
		if token and all(char in ";&|()<>\n" for char in token):
			if "<" in token or ">" in token:
				redirect = token
				continue
			for index, word in enumerate(words):
				match = ASSIGNMENT.match(word)
				if not match:
					break
				if index == len(words) - 1:
					variables.update(m.groups() for m in map(ASSIGNMENT.match, words))
			if words[:1] == ["for"] and len(words) > 3:
				variables[words[1]] = next((item for item in words[3:] if is_env(item)), words[3])
			if words[:1] == ["cd"] and len(words) > 1:
				cwd = os.path.join(cwd, os.path.expanduser(words[1]))
			else:
				check_simple(words, cwd, listing, depth)
			if token == "|":
				listing = strip_wrappers(words) if strip_wrappers(words)[:1] in (["find"], ["git"]) else listing
			else:
				listing = []
			words, redirect = [], ""
			continue
		token = re.sub(r"\$\{?(\w+)\}?", lambda match: variables.get(match.group(1), match.group(0)), token)
		if redirect:
			if redirect == "<" and is_env(token):
				raise Denied
			redirect = ""
			continue
		words.append(token)


def check_call(name: str, arguments: dict[str, object], cwd: str) -> None:
	"""Check one tool call of any of the three agents."""
	command = arguments.get("command") or arguments.get("CommandLine") or arguments.get("cmd")
	if name.lower() == "apply_patch":
		return
	if isinstance(command, list):
		command = " ".join(shlex.quote(str(item)) for item in command)
	if isinstance(command, str):
		check_command(command, str(arguments.get("Cwd") or cwd))
		return
	if re.search(r"write|create", name, re.IGNORECASE):
		return
	path_keys = re.compile(r"path|file|uri|directory|includes|glob", re.IGNORECASE)
	for key, value in arguments.items():
		for item in value if isinstance(value, list) else [value]:
			if path_keys.search(key) and isinstance(item, str) and "\n" not in item and not item.startswith("!") and is_env(item):
				raise Denied
	if name == "grep_search":
		includes = [str(item) for item in arguments.get("Includes") or []]
		excluded = any(item.startswith("!") and is_env(item) for item in includes)
		narrowed = [item for item in includes if not item.startswith("!")]
		if not excluded and (not narrowed or any(fnmatch.fnmatch(sample, item) for sample in SAMPLES for item in narrowed)):
			if tree_has_env(str(arguments.get("SearchPath") or cwd)):
				raise Denied


def main() -> None:
	"""Read one hook event from stdin and answer in the format of the agent that sent it."""
	event = json.load(sys.stdin)
	is_agy = "toolCall" in event
	call = event["toolCall"] if is_agy else {"name": event.get("tool_name"), "args": event.get("tool_input")}
	arguments = call.get("args") if isinstance(call.get("args"), dict) else {}
	try:
		check_call(str(call.get("name") or ""), arguments, str(event.get("cwd") or os.getcwd()))
	except Denied:
		answer = {"decision": "deny", "reason": REASON} if is_agy else {"hookSpecificOutput": {
			"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": REASON}}
		print(json.dumps(answer, ensure_ascii=False))
		return
	if is_agy:
		print("{}")


if __name__ == "__main__":
	main()
