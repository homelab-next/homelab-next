# SPDX-License-Identifier: Apache-2.0
# SenseNova-Decision (https://github.com/OpenSenseNova/SenseNova-Decision, Apache-2.0; its bundled llama.cpp
# fork is MIT) built from one pinned commit, as the image the module `llamacpp` runs with
# llamacpp_program: sensenova-decision (README.md, "A second program"). The context is modules/llamacpp
# (Dockerfile.dockerignore lets in only the starter beside this file); the source comes from GitHub and is
# refused unless it is the pinned commit. The upstream publishes no tags. Its copy of llama.cpp leaves the
# Vulkan backend out, so that one folder (ggml/src/ggml-vulkan) comes from the public llama.cpp at the
# commit the copy was made from, pinned the same way.
#
# Built: the program `sensenova-decision-infer` from src/llama.cpp with Vulkan (not the upstream's top
# CMakeLists, which forces CUDA), and the files its Python server imports to serve a GGUF file. No weights
# (they are the model store's, mounted read-only), no NVIDIA runtime, no root. The base is pinned by the
# digest of its multi-architecture index; apt packages are not pinned, so a rebuild has another digest.
ARG BASE=ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG SENSENOVA_VERSION=1.0.2
ARG SENSENOVA_COMMIT=757d60d89cd1759679ca64eee1ab281520644e58
ARG LLAMACPP_COMMIT=869790b695c4bd6b0d0f5f5b3e5aa23009dab784

# ---- 1. the source at the pinned commit, and the program
FROM ${BASE} AS build
ARG SENSENOVA_COMMIT
ARG LLAMACPP_COMMIT
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates cmake git glslc libvulkan-dev ninja-build python3 spirv-headers \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    pinned() { \
        git init -q "$1"; git -C "$1" fetch -q --depth 1 "https://github.com/$2.git" "$3"; \
        got=$(git -C "$1" rev-parse 'FETCH_HEAD^{commit}'); \
        [ "$got" = "$3" ] || { echo "$2: fetched ${got}, the recipe pins $3"; exit 1; }; \
    }; \
    pinned /src OpenSenseNova/SenseNova-Decision "${SENSENOVA_COMMIT}"; \
    git -C /src checkout -q --detach "${SENSENOVA_COMMIT}"; \
    pinned /upstream ggml-org/llama.cpp "${LLAMACPP_COMMIT}"; \
    git -C /upstream archive "${LLAMACPP_COMMIT}" ggml/src/ggml-vulkan | tar -x -C /src/src/llama.cpp; \
    test -f /src/src/llama.cpp/ggml/src/ggml-vulkan/CMakeLists.txt
RUN cmake -S /src/src/llama.cpp -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
        -DGGML_VULKAN=ON -DGGML_CUDA=OFF -DGGML_NATIVE=OFF -DLLAMA_BUILD_COMMON=ON -DLLAMA_BUILD_TOOLS=ON \
        -DLLAMA_BUILD_SERVER=ON -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_APP=OFF \
        -DLLAMA_BUILD_MTMD=OFF -DLLAMA_BUILD_UI=OFF -DLLAMA_OPENSSL=OFF \
    && cmake --build /build --target sensenova-decision-infer -j "$(nproc)"
# what ships: the program, the server's GGUF path (standard library only) and the licences
RUN set -eu; \
    mkdir -p /out/bin /out/sensenova_decision /out/licenses; \
    cp /build/bin/sensenova-decision-infer /out/bin/; \
    cd /src; \
    cp serve_sensenova_decision.py decision_openapi.py /out/; \
    cp sensenova_decision/__init__.py sensenova_decision/structured.py /out/sensenova_decision/; \
    cp LICENSE sensenova_decision/NOTICE /out/licenses/; \
    cp src/llama.cpp/LICENSE /out/licenses/LICENSE-llama.cpp; \
    cp src/llama.cpp/licenses/* /out/licenses/
# One change to the maker's server: a chat call gets 501 "not implemented", as llama-server's decision mode
# answers it. The maker's 404 could as well mean a wrong address, and the swap gate must know the difference.
RUN set -eu; \
    f=/out/serve_sensenova_decision.py; \
    [ "$(grep -c '^        if path not in ENDPOINTS:$' "$f")" = 1 ] || { echo "the server's POST handler changed: look again"; exit 1; }; \
    sed -i 's|^        if path not in ENDPOINTS:$|        if path == "/v1/chat/completions":  # added by the homelab-next image recipe\n            return self.send_json(501, {"error": {"code": 501, "type": "not_supported_error", "message": "This model is a decision model: it does not chat"}})\n&|' "$f"; \
    grep -q '^        if path == "/v1/chat/completions":' "$f"

# ---- 2. the runtime image
FROM ${BASE}
ARG SENSENOVA_VERSION
ARG SENSENOVA_COMMIT
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 libvulkan1 mesa-vulkan-drivers python3 \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/*
COPY --from=build /out/ /opt/sensenova/
COPY image-sensenova/run.sh /opt/sensenova/run.sh
# media/ stays empty and unwritable: it is the server's --media-root, so no path in a request can be read.
# The import and the program's own help prove that what was copied is complete.
RUN set -eu; \
    chmod -R a+rX,go-w /opt/sensenova; chmod 0755 /opt/sensenova/run.sh /opt/sensenova/bin/sensenova-decision-infer; \
    install -d -m 0555 /opt/sensenova/media; \
    ! ldd /opt/sensenova/bin/sensenova-decision-infer | grep 'not found'; \
    /opt/sensenova/bin/sensenova-decision-infer --help > /dev/null; \
    PYTHONDONTWRITEBYTECODE=1 python3 -I -c "import sys; sys.path.insert(0, '/opt/sensenova'); import serve_sensenova_decision"
# /cache is the one writable path (the module mounts its own directory there: the driver's compiled shaders)
ENV HOME=/cache XDG_CACHE_HOME=/cache LANG=C.UTF-8 PYTHONUNBUFFERED=1 PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1
LABEL org.opencontainers.image.title="SenseNova-Decision (Vulkan)" \
      org.opencontainers.image.source="https://github.com/OpenSenseNova/SenseNova-Decision" \
      org.opencontainers.image.licenses="Apache-2.0 AND MIT" \
      org.opencontainers.image.version="${SENSENOVA_VERSION}" \
      org.opencontainers.image.revision="${SENSENOVA_COMMIT}"
USER 61000:61000
# The health check is the module's, in its compose file (python3 asks GET /health).
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["python3", "/opt/sensenova/serve_sensenova_decision.py"]
