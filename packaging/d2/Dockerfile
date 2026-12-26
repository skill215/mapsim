FROM scratch
ARG TOOL_SHA256
LABEL org.opencontainers.image.title="mapsim-peer" \
      org.opencontainers.image.version="0.1.0-d2.4-local" \
      org.opencontainers.image.source="https://github.com/skill215/mapsim" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.mapsim.peer.sha256="$TOOL_SHA256"
COPY payload/ /opt/mapsim/
USER 65532:65532
ENTRYPOINT ["/opt/mapsim/mapsim-peer"]
