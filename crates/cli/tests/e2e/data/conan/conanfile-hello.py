# SPDX-License-Identifier: AGPL-3.0-only
from conan import ConanFile
from conan.tools.files import copy
class H(ConanFile):
    name = "hello"
    version = "1.0"
    package_type = "header-library"
    exports_sources = "hello.h"
    no_copy_source = True
    def package(self):
        copy(self, "hello.h", self.source_folder, self.package_folder + "/include")
    def package_info(self):
        self.cpp_info.bindirs = []
        self.cpp_info.libdirs = []
