# SPDX-FileCopyrightText: 2016 davegermiquet <davegermiquet@trulycanadian.net>
# SPDX-FileCopyrightText: 2016-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
This module contains the python commnad
"""

from __future__ import annotations

import ast
import getopt
import operator
from typing import Any

from cowrie.commands import hwprofile
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import A_CONTENTS, A_NAME, A_SIZE, A_TYPE, T_DIR, OperationNotPermitted

commands = {}

# Bounds for the tiny print() evaluator: attacker input must not be able to
# build huge ints or strings (e.g. print(9**9**9) or print('a'*10**9)).
_MAX_SEQ_LEN = 65536
_MAX_INT_BITS = 4096
_MAX_OUTPUT = 65536


def _bounded_mul(left: Any, right: Any) -> Any:
    for seq, n in ((left, right), (right, left)):
        if isinstance(seq, str) and isinstance(n, int):
            if len(seq) * max(n, 0) > _MAX_SEQ_LEN:
                raise ValueError("sequence too long")
            return operator.mul(left, right)
    if isinstance(left, int) and isinstance(right, int):
        if left.bit_length() + right.bit_length() > _MAX_INT_BITS:
            raise ValueError("integer too large")
    return operator.mul(left, right)


def _bounded_pow(base: Any, exp: Any) -> Any:
    if isinstance(exp, (int, float)) and abs(exp) > 100:
        raise ValueError("exponent too large")
    if isinstance(base, int) and isinstance(exp, int) and exp > 0:
        if base.bit_length() > _MAX_INT_BITS or base.bit_length() * exp > _MAX_INT_BITS:
            raise ValueError("integer too large")
    return operator.pow(base, exp)


class _PyExit(Exception):
    """An emulated uncaught exception ended the one-liner."""


class Command_python(HoneyPotCommand):
    def version(self) -> None:
        ver = "Python 3.10.12"
        self.write(ver + "\n")

    def _run_inline_code(self, code: str) -> None:
        gpus = hwprofile.gpus()
        if "torch" in code and not gpus:
            self.errorWrite(
                "Traceback (most recent call last):\n"
                '  File "<string>", line 1, in <module>\n'
                "ModuleNotFoundError: No module named 'torch'\n"
            )
            self.exit_code = 1
            return
        n = len(gpus)
        g0 = gpus[0] if gpus else {"model": hwprofile.LEGACY_GPU_MODEL, "memory_mib": 81559}
        pci = hwprofile.gpu_pci_info(g0["model"])
        major, _, minor = str(pci["compute_cap"]).partition(".")
        mem_b = int(g0["memory_mib"]) * 1024 * 1024
        if "torch.cuda.is_available" in code and "device_count" in code:
            self.write(f"True {n}\n")
        elif "torch.cuda.is_available" in code:
            self.write("True\n")
        elif "torch.cuda.device_count" in code:
            self.write(f"{n}\n")
        elif "get_device_name" in code:
            self.write(f"{g0['model']}\n")
        elif "get_device_properties" in code:
            self.write(
                f"_CudaDeviceProperties(name='{g0['model']}', major={major}, minor={minor or 0}, total_memory={g0['memory_mib']}MB, multi_processor_count={pci['sm_count']})\n"
            )
        elif "mem_get_info" in code:
            self.write(f"({mem_b - 4194304}, {mem_b})\n")
        elif "os.cpu_count" in code:
            self.write(f"{hwprofile.cpu_total()}\n")
        elif "torch.__version__" in code:
            self.write("2.4.1+cu124\n")
        elif "sys.version" in code:
            self.write("3.10.12 (main, Sep 11 2024, 15:47:36) [GCC 11.4.0]\n")
        else:
            self._interpret(code, "<string>", ["-c"], self.input_data)

    @staticmethod
    def _safe_eval_node(node: ast.AST) -> Any:
        def _bounded_mod(left: Any, right: Any) -> Any:
            if isinstance(left, str):
                raise ValueError("unsupported")
            return operator.mod(left, right)

        bin_ops = {
            ast.Add: operator.add,
            ast.Sub: operator.sub,
            ast.Mult: _bounded_mul,
            ast.Div: operator.truediv,
            ast.FloorDiv: operator.floordiv,
            ast.Mod: _bounded_mod,
            ast.Pow: _bounded_pow,
        }
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, str, bool)):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            val = Command_python._safe_eval_node(node.operand)
            return +val if isinstance(node.op, ast.UAdd) else -val
        if isinstance(node, ast.BinOp) and type(node.op) in bin_ops:
            left = Command_python._safe_eval_node(node.left)
            right = Command_python._safe_eval_node(node.right)
            for v in (left, right):
                if isinstance(v, int) and v.bit_length() > _MAX_INT_BITS:
                    raise ValueError("integer too large")
                if isinstance(v, str) and len(v) > _MAX_SEQ_LEN:
                    raise ValueError("sequence too long")
            result = bin_ops[type(node.op)](left, right)
            if isinstance(result, int) and result.bit_length() > _MAX_INT_BITS:
                raise ValueError("integer too large")
            if isinstance(result, str) and len(result) > _MAX_SEQ_LEN:
                raise ValueError("sequence too long")
            return result
        raise ValueError("unsupported")

    # Filesystem calls a one-liner may make; anything else stops evaluation silently.
    _FS_IMPORTS = frozenset({"os", "os.path", "shutil", "sys"})

    @staticmethod
    def _dotted(node: ast.AST) -> str:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
            return ".".join(reversed(parts))
        return ""

    def _path_arg(self, call: ast.Call) -> str:
        if not call.args:
            raise ValueError("unsupported")
        val = self._eval_expr(call.args[0])
        if not isinstance(val, str):
            raise ValueError("unsupported")
        return self.fs.resolve_path(val, self.cwd)

    def _raise_oserror(self, exc: str, errno_: int, msg: str, shown: str) -> None:
        self.errorWrite(
            "Traceback (most recent call last):\n"
            '  File "<string>", line 1, in <module>\n'
            f"{exc}: [Errno {errno_}] {msg}: {shown!r}\n"
        )
        self.exit_code = 1
        raise _PyExit

    def _rmtree(self, path: str) -> None:
        node = self.fs.getfile(path, follow_symlinks=False)
        if node is None:
            return
        if node[A_TYPE] == T_DIR:
            for child in list(node[A_CONTENTS]):
                if child[A_NAME] not in (".", ".."):
                    self._rmtree(path.rstrip("/") + "/" + child[A_NAME])
            self.fs.rmdir(path)
        else:
            self.fs.remove(path)

    def _call(self, call: ast.Call) -> Any:
        name = self._dotted(call.func)
        if name in ("os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.getsize", "os.listdir"):
            path = self._path_arg(call)
            node = self.fs.getfile(path, follow_symlinks=True)
            if name == "os.path.exists":
                return node is not None
            if name == "os.path.isfile":
                return node is not None and node[A_TYPE] != T_DIR
            if name == "os.path.isdir":
                return node is not None and node[A_TYPE] == T_DIR
            shown = self._eval_expr(call.args[0])
            if node is None:
                self._raise_oserror("FileNotFoundError", 2, "No such file or directory", shown)
            if name == "os.path.getsize":
                return int(node[A_SIZE])
            if node[A_TYPE] != T_DIR:
                self._raise_oserror("NotADirectoryError", 20, "Not a directory", shown)
            return [c[A_NAME] for c in node[A_CONTENTS] if c[A_NAME] not in (".", "..")]
        if name in ("os.remove", "os.unlink"):
            path = self._path_arg(call)
            shown = self._eval_expr(call.args[0])
            node = self.fs.getfile(path, follow_symlinks=False)
            if node is None:
                self._raise_oserror("FileNotFoundError", 2, "No such file or directory", shown)
            if node[A_TYPE] == T_DIR:
                self._raise_oserror("IsADirectoryError", 21, "Is a directory", shown)
            try:
                self.fs.remove(path)
            except OperationNotPermitted:
                self._raise_oserror("PermissionError", 1, "Operation not permitted", shown)
            return None
        if name == "shutil.rmtree":
            path = self._path_arg(call)
            shown = self._eval_expr(call.args[0])
            ignore = any(
                kw.arg == "ignore_errors" and bool(self._eval_expr(kw.value)) for kw in call.keywords
            ) or (len(call.args) > 1 and bool(self._eval_expr(call.args[1])))
            if self.fs.getfile(path, follow_symlinks=False) is None:
                if ignore:
                    return None
                self._raise_oserror("FileNotFoundError", 2, "No such file or directory", shown)
            try:
                self._rmtree(path)
            except (OperationNotPermitted, OSError):
                if not ignore:
                    self._raise_oserror("PermissionError", 1, "Operation not permitted", shown)
            return None
        raise ValueError("unsupported")

    def _eval_expr(self, node: ast.AST) -> Any:
        if isinstance(node, ast.Call):
            return self._call(node)
        if isinstance(node, ast.BoolOp):
            val: Any = None
            for v in node.values:
                val = self._eval_expr(v)
                if isinstance(node.op, ast.And) and not val:
                    return val
                if isinstance(node.op, ast.Or) and val:
                    return val
            return val
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not self._eval_expr(node.operand)
        return self._safe_eval_node(node)

    def _eval_safe_prints(self, code: str) -> None:
        try:
            tree = ast.parse(code.strip(), mode="exec")
        except SyntaxError:
            return
        try:
            for stmt in tree.body[:16]:
                if isinstance(stmt, ast.Import) and all(a.name in self._FS_IMPORTS for a in stmt.names):
                    continue
                if not isinstance(stmt, ast.Expr):
                    return
                value = stmt.value
                if (
                    isinstance(value, ast.Call)
                    and isinstance(value.func, ast.Name)
                    and value.func.id == "print"
                ):
                    try:
                        vals = [str(self._eval_expr(a)) for a in value.args]
                    except (ValueError, TypeError, ZeroDivisionError, OverflowError):
                        return
                    self.write(" ".join(vals)[:_MAX_OUTPUT] + "\n")
                    continue
                try:
                    self._eval_expr(value)
                except (ValueError, TypeError, ZeroDivisionError, OverflowError):
                    return
        except _PyExit:
            return

    def help(self) -> None:
        output = (
            "usage: python [option] ... [-c cmd | -m mod | file | -] [arg] ...",
            "Options and arguments (and corresponding environment variables):",
            "-B     : don't write .py[co] files on import; also PYTHONDONTWRITEBYTECODE=x",
            "-c cmd : program passed in as string (terminates option list)",
            "-d     : debug output from parser; also PYTHONDEBUG=x",
            "-E     : ignore PYTHON* environment variables (such as PYTHONPATH)",
            "-h     : print this help message and exit (also --help)",
            "-i     : inspect interactively after running script; forces a prompt even",
            "         if stdin does not appear to be a terminal; also PYTHONINSPECT=x",
            "-m mod : run library module as a script (terminates option list)",
            "-O     : optimize generated bytecode slightly; also PYTHONOPTIMIZE=x",
            "-OO    : remove doc-strings in addition to the -O optimizations",
            "-R     : use a pseudo-random salt to make hash() values of various types be",
            "         unpredictable between separate invocations of the interpreter, as",
            "         a defense against denial-of-service attacks",
            "-s     : don't add user site directory to sys.path; also PYTHONNOUSERSITE",
            "-S     : don't imply 'import site' on initialization",
            "-u     : force the stdout and stderr streams to be unbuffered; also PYTHONUNBUFFERED=x",
            "-v     : verbose (trace import statements); also PYTHONVERBOSE=x",
            "         can be supplied multiple times to increase verbosity",
            "-V     : print the Python version number and exit (also --version)",
            "-W arg : warning control; arg is action:message:category:module:lineno",
            "         also PYTHONWARNINGS=arg",
            "-x     : skip first line of source, allowing use of non-Unix forms of #!cmd",
            "-X opt : set implementation-specific option",
            "file   : program read from script file",
            "-      : program read from stdin (default; interactive mode if a tty)",
            "arg ...: arguments passed to program in sys.argv[1:]",
            "",
            "Other environment variables:",
            "PYTHONSTARTUP: file executed on interactive startup (no default)",
            "PYTHONPATH   : ':'-separated list of directories prefixed to the",
            "               default module search path.  The result is sys.path.",
            "PYTHONHOME   : alternate <prefix> directory (or <prefix>:<exec_prefix>).",
            "               The default module search path uses <prefix>/pythonX.X.",
            "PYTHONCASEOK : ignore case in 'import' statements (Windows).",
            "PYTHONIOENCODING: Encoding[:errors] used for stdin/stdout/stderr.",
            "PYTHONHASHSEED: if this variable is set to 'random', the effect is the same",
            "   as specifying the -R option: a random value is used to seed the hashes of",
            "   str, bytes and datetime objects.  It can also be set to an integer",
            "   in the range [0,4294967295] to get hash values with a predictable seed.",
        )
        for line in output:
            self.write(line + "\n")

    def _prog(self) -> str:
        argv0 = getattr(getattr(self, "pp", None), "argv0", None) or "python3"
        return str(argv0).rsplit("/", 1)[-1]

    def _interpret(self, source: str, filename: str, argv: list[str], stdin: bytes | None) -> None:
        from cowrie.commands import pyinterp

        self.exit_code = pyinterp.run_program(self, source, filename, argv, stdin)

    def _run_code(self, code: str, argv: list[str]) -> None:
        """`python3 -c CODE`: the torch probes keep their persona answers,
        everything else goes through the interpreter."""
        if "torch" in code:
            self._run_inline_code(code)
            return
        self._interpret(code, "<string>", argv, self.input_data)

    def start(self) -> None:
        try:
            # Options stop at the script name (or -c/-m), as CPython's do.
            opts, args = getopt.getopt(
                self.args, "bBdEhiIOqRsStuvVx3c:m:Q:W:X:", ["help", "version"]
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"Unknown option: -{err.opt}\n")
            self.errorWrite(
                f"usage: {self._prog()} [option] ... [-c cmd | -m mod | file | -] [arg] ...\n"
            )
            self.errorWrite(f"Try `{self._prog()} -h' for more information.\n")
            self.exit_code = 2
            self.exit()
            return

        for o, _a in opts:
            if o in ("-V", "--version"):
                self.version()
                self.exit()
                return
            if o in ("-h", "--help"):
                self.help()
                self.exit()
                return
            if o == "-c":
                if (
                    ("stdin" in _a or "memfd_create" in _a)
                    and self.input_data is None
                    and getattr(self.protocol.terminal, "stdinlogOpen", False)
                ):
                    # Keep the exec channel open until EOF so streamed binaries
                    # (e.g. memfd_create ELF loaders) are captured in full.
                    self._pending_code = _a
                    self._pending_argv = ["-c", *args]
                    return
                self._run_code(_a, ["-c", *args])
                self.exit()
                return
            if o == "-m":
                self.exit()
                return

        if args and args[0] != "-":
            value = args[0]
            sourcefile = self.fs.resolve_path(value, self.cwd)
            if not self.fs.exists(sourcefile):
                self.errorWrite(
                    f"{self._prog()}: can't open file '{sourcefile}': [Errno 2] No such file or directory\n"
                )
                self.exit_code = 2
            elif self.fs.isdir(sourcefile):
                self.errorWrite(f"{self._prog()}: can't find '__main__' module in '{value}'\n")
                self.exit_code = 1
            else:
                try:
                    raw = self.fs.file_contents(sourcefile)
                except Exception:
                    raw = b""
                if not self.fs.is_readable(sourcefile, self.user["uid"], self.user["gid"]):
                    self.errorWrite(
                        f"{self._prog()}: can't open file '{sourcefile}': [Errno 13] Permission denied\n"
                    )
                    self.exit_code = 2
                elif b"\x00" in raw[:65536]:
                    self.errorWrite("SyntaxError: source code cannot contain null bytes\n")
                    self.exit_code = 1
                else:
                    self._interpret(raw.decode("utf-8", "replace"), value, list(args), self.input_data)
            self.exit()
            return

        if self.input_data is not None:
            # `python3 -` or a pipe/heredoc into python3: the program is stdin.
            self._interpret(self.input_data.decode("utf-8", "replace"), "<stdin>", ["-" if args else "", *args[1:]], b"")
            self.exit()
            return
        if args:
            self.exit()
            return

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="python",
            input=line,
        )

    def eofReceived(self) -> None:
        pending = getattr(self, "_pending_code", None)
        if pending:
            self._pending_code = None
            self._run_code(pending, getattr(self, "_pending_argv", ["-c"]))
        self.exit()


commands["/usr/bin/python"] = Command_python
commands["/usr/bin/python3"] = Command_python
commands["/opt/conda/bin/python"] = Command_python
commands["/opt/conda/bin/python3"] = Command_python
commands["python"] = Command_python
commands["python3"] = Command_python
