# syntax=docker/dockerfile:1
# One build, four small runtime images: gateway, cli, mockllm, mockmcp.
# A fifth, gateway-classifier, is the gateway with a prompt-injection model
# inside (x86-64 only; docs/cpu-classifier.md). Building the others does not
# download it.

FROM rust:1-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS source
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
# fw-detect compiles the built-in content filter packs in (include_str!).
COPY filterpacks ./filterpacks

FROM source AS build
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p fw-gateway -p fw-cli -p fw-mockllm -p fw-mockmcp \
    && mkdir -p /out \
    && cp target/release/fw-gateway target/release/fw target/release/fw-mockllm target/release/fw-mockmcp /out/

FROM source AS build-classifier
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p fw-gateway --features fw-gateway/onnx \
    && mkdir -p /out && cp target/release/fw-gateway /out/

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime-base
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home fw
# The terms the software comes under go with every copy of it.
COPY LICENSE NOTICE /usr/share/doc/ai-firewall/
USER fw

FROM runtime-base AS gateway
COPY --from=build /out/fw-gateway /usr/local/bin/fw-gateway
EXPOSE 8080
ENTRYPOINT ["fw-gateway"]

# ONNX Runtime and the model, each pinned by version and SHA-256: a changed
# file stops the build. The gateway checks the model's hash again at start.
FROM runtime-base AS classifier-files
USER root
ADD --checksum=sha256:bb169b7e374731730d2ae406fb39de7be4b315f413a9132efe896261c31bb503 \
    https://github.com/microsoft/onnxruntime/releases/download/v1.32.0/onnxruntime-linux-x64-1.32.0.tgz /dl/ort.tgz
ADD --chmod=644 --checksum=sha256:94068c581c389ea3f1bbe0231d8e6e135793b2a19f725b54207684962f8fd2a8 \
    https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-edge/resolve/5ad6f87229f61dc293d0c7dee2e8ce09396adf81/onnx/int8_int4_embeddings_x86_weight_only/model.onnx /opt/fw-classifier/
ADD --chmod=644 --checksum=sha256:b3f42c219f2199c2c79649d4a8dee96a1868db65f15ab83fc47978a485e1ade3 \
    https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-edge/resolve/5ad6f87229f61dc293d0c7dee2e8ce09396adf81/tokenizer.json /opt/fw-classifier/
ADD --chmod=644 --checksum=sha256:cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 \
    https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-edge/resolve/5ad6f87229f61dc293d0c7dee2e8ce09396adf81/LICENSE /opt/fw-classifier/MODEL-LICENSE
RUN mkdir /tmp/ort && tar -xzf /dl/ort.tgz -C /tmp/ort --strip-components=1 --no-same-owner \
    && cp -L /tmp/ort/lib/libonnxruntime.so /opt/fw-classifier/ \
    && cp /tmp/ort/LICENSE /opt/fw-classifier/ONNXRUNTIME-LICENSE \
    && cp /tmp/ort/ThirdPartyNotices.txt /opt/fw-classifier/ONNXRUNTIME-NOTICES.txt \
    && chmod -R a+rX /opt/fw-classifier

FROM runtime-base AS gateway-classifier
COPY --from=classifier-files /opt/fw-classifier /opt/fw-classifier
COPY --from=build-classifier /out/fw-gateway /usr/local/bin/fw-gateway
ENV ORT_DYLIB_PATH=/opt/fw-classifier/libonnxruntime.so \
    FW_CLASSIFIER=onnx \
    FW_CLASSIFIER_MODEL=/opt/fw-classifier/model.onnx \
    FW_CLASSIFIER_TOKENIZER=/opt/fw-classifier/tokenizer.json \
    FW_CLASSIFIER_SHA256=94068c581c389ea3f1bbe0231d8e6e135793b2a19f725b54207684962f8fd2a8 \
    FW_CLASSIFIER_OUTPUT=injection-logits
EXPOSE 8080
ENTRYPOINT ["fw-gateway"]

FROM runtime-base AS cli
COPY --from=build /out/fw /usr/local/bin/fw
ENTRYPOINT ["fw"]

FROM runtime-base AS mockllm
COPY --from=build /out/fw-mockllm /usr/local/bin/fw-mockllm
EXPOSE 9000
ENTRYPOINT ["fw-mockllm"]

FROM runtime-base AS mockmcp
COPY --from=build /out/fw-mockmcp /usr/local/bin/fw-mockmcp
EXPOSE 9100
ENTRYPOINT ["fw-mockmcp"]
