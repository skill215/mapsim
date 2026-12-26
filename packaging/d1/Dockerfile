FROM scratch AS base
ARG MODE
ARG VERSION
ARG REVISION
ARG ASSETS
ARG MANIFEST
LABEL org.opencontainers.image.source="https://github.com/skill215/mapsim" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.title="mapsim-$MODE" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Offline MAP simulator. SIGTRAN requires a pinned local runtime. Run runtime-kit to export its preparation tools." \
      io.mapsim.program.revision="$REVISION" \
      io.mapsim.release.manifest="$MANIFEST" \
      io.mapsim.assets.sha256="$ASSETS"
COPY payload/ /opt/mapsim/
USER 65532:65532
HEALTHCHECK --interval=5s --timeout=4s --start-period=45s --retries=3 CMD ["/opt/mapsim/control","health"]

FROM base AS memory
ENTRYPOINT ["/opt/mapsim/control"]
CMD ["serve"]

FROM base AS sigtran
ARG PEER_SHA
LABEL io.mapsim.peer.contract="mapsim.peer.v1" io.mapsim.peer.sha256="$PEER_SHA"
ENTRYPOINT ["/opt/mapsim/mapsim-peer"]
CMD ["serve"]
