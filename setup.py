"""Build the optional Linux ctypes library during a normal source install."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext
from setuptools.errors import CompileError


class BuildWechatLibrary(build_ext):
    def get_ext_filename(self, fullname):
        return os.path.join(*fullname.split(".")) + ".so"

    def build_extension(self, ext):
        output = Path(self.get_ext_fullpath(ext.name)).resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        script = Path(__file__).resolve().parent / "native/wechat_decrypt_rs/build.sh"
        try:
            subprocess.run([script, output], check=True)
        except (OSError, subprocess.CalledProcessError) as exc:
            output.unlink(missing_ok=True)
            raise CompileError("optional WeChat accelerator could not be built") from exc


extensions = []
if sys.platform == "linux" and shutil.which("cargo"):
    extensions.append(Extension(
        "chatlog_keeper.scripts.libchatlog_wechat_decrypt", sources=[], optional=True
    ))

setup(ext_modules=extensions, cmdclass={"build_ext": BuildWechatLibrary})
