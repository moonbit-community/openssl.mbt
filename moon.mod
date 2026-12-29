name = "tonyfettes/openssl"

version = "0.2.3"

import {
  "tonyfettes/c@0.8.0",
}

readme = "README.md"

repository = "https://github.com/moonbit-community/openssl.mbt"

license = "Apache-2.0"

keywords = [ ]

description = ""

source = "src"

preferred_target = "native"

options(
  "--moonbit-unstable-prebuild": "build.mbtx",
)
