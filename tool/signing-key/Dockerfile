# Runs cargokit's key generator for tool/new_signing_key.sh (DART=docker), so a maintainer needs no
# Dart install. The image is pinned by digest; Dependabot proposes updates.
# Built with flutter/cargokit/build_tool as the context.
FROM dart:3.14.1@sha256:03af67a8d531455f8389a37a5cc58db468406d85e4cbb14d320aa4dabb030c70

WORKDIR /build_tool
COPY . .
RUN dart pub get
# No network at run time: the key is generated offline and printed once to the calling script.
ENTRYPOINT ["dart", "run", "build_tool", "gen-key"]
