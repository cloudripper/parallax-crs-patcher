# =============================================================================
# ParallaxCRS patcher: the target build
# =============================================================================
# Compiles the target project and submits the `build` and `src` outputs
# (bin/compile_target).
# =============================================================================

ARG target_base_image
ARG crs_version

FROM ${target_base_image}

# Install libCRS
COPY --from=libcrs . /libCRS
RUN /libCRS/install.sh

COPY bin/compile_target /usr/local/bin/compile_target
COPY bin/prune_build_artifacts /usr/local/bin/prune_build_artifacts

CMD ["compile_target"]
