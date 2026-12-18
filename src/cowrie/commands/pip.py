from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

PACKAGES = [
    ("accelerate", "0.34.2"),
    ("bitsandbytes", "0.44.1"),
    ("deepspeed", "0.15.1"),
    ("flash-attn", "2.6.3"),
    ("huggingface-hub", "0.25.1"),
    ("numpy", "1.26.4"),
    ("nvidia-cublas-cu12", "12.4.5.8"),
    ("nvidia-cuda-runtime-cu12", "12.4.127"),
    ("nvidia-nccl-cu12", "2.21.5"),
    ("ray", "2.37.0"),
    ("safetensors", "0.4.5"),
    ("torch", "2.4.1+cu124"),
    ("transformers", "4.45.2"),
    ("triton", "3.0.0"),
    ("vllm", "0.6.2"),
    ("wandb", "0.18.3"),
]


class Command_pip(HoneyPotCommand):
    def call(self) -> None:
        if not self.args or self.args[0] in ("-h", "--help"):
            self.write("Usage:\n  pip <command> [options]\n\nCommands:\n  install, list, show, freeze\n")
            return
        sub = self.args[0]
        if sub in ("-V", "--version"):
            self.write("pip 24.2 from /opt/conda/lib/python3.10/site-packages/pip (python 3.10)\n")
            return
        if sub == "list":
            self.write("Package                  Version\n------------------------ -----------\n")
            for name, ver in PACKAGES:
                self.write(f"{name:<24} {ver}\n")
            return
        if sub == "freeze":
            for name, ver in PACKAGES:
                self.write(f"{name}=={ver}\n")
            return
        if sub == "install" and len(self.args) > 1:
            pkg = self.args[-1]
            self.write(
                f"Collecting {pkg}\n"
                f"  Downloading {pkg}-0.1.0-py3-none-any.whl (42 kB)\n"
                f"Successfully installed {pkg}-0.1.0\n"
            )
            return


commands["/usr/bin/pip"] = Command_pip
commands["/usr/bin/pip3"] = Command_pip
commands["/opt/conda/bin/pip"] = Command_pip
commands["/opt/conda/bin/pip3"] = Command_pip
commands["pip"] = Command_pip
commands["pip3"] = Command_pip
