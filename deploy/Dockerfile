# The rootpassd image, ghcr.io/rootcard/rootpassd: the static binary and nothing else. The context is the folder that
# scripts/package-server.sh writes, so no step runs in the image and one machine makes it for every architecture:
#   sh scripts/package-server.sh && docker build -f deploy/Dockerfile -t rootpassd target/server
FROM scratch
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/rootcard/rootpass" \
      org.opencontainers.image.description="The rootpass sync server: stores ciphertext only" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --chmod=755 ${TARGETARCH}/rootpassd /rootpassd
COPY licenses.txt /licenses.txt
# A new named volume takes the owner of this folder.
COPY --chown=65532:65532 data /data
USER 65532:65532
ENV ROOTPASSD_LISTEN=0.0.0.0:8788 ROOTPASSD_DATA=/data/
VOLUME /data
EXPOSE 8788
# As process 1, rootpassd would not react to SIGTERM. Every change is on disk before it is answered ([SRV-19]).
STOPSIGNAL SIGKILL
ENTRYPOINT ["/rootpassd"]
