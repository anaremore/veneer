from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_nvcc(HoneyPotCommand):
    def call(self) -> None:
        if any(a in ("-V", "--version") for a in self.args):
            self.write(
                "nvcc: NVIDIA (R) Cuda compiler driver\n"
                "Cuda compilation tools, release 12.4, V12.4.131\n"
                "Build cuda_12.4.r12.4/compiler.34097967_0\n"
            )
            return
        if any(a in ("-h", "--help") for a in self.args):
            self.write(
                "Usage  : nvcc [options] <inputfile>\n"
                "Options:\n"
                "  --version (-V)              Print version information on this tool\n"
                "  --gpu-architecture (-arch)  Specify target NVIDIA GPU class (e.g. sm_90)\n"
                "  --output-file (-o)          Specify name and location of the output file\n"
            )
            return
        if not self.args:
            self.errorWrite("nvcc fatal   : No input files specified; use option --help for more information\n")
            self.exit_code = 1
            return
        self.exit_code = 0


commands["/usr/local/cuda/bin/nvcc"] = Command_nvcc
commands["/usr/local/cuda-12.4/bin/nvcc"] = Command_nvcc
commands["/usr/bin/nvcc"] = Command_nvcc
commands["nvcc"] = Command_nvcc
