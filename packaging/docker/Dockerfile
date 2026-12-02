FROM __SYNCEXTEND_PINNED_RUNTIME_IMAGE__
COPY --chmod=0555 syncd /usr/local/bin/syncd
COPY --chmod=0555 entrypoint.sh /usr/local/bin/sync-extend-entrypoint
COPY --chmod=0555 healthcheck.sh /usr/local/bin/sync-extend-healthcheck
COPY --chmod=0444 SOURCE.json /usr/share/sync-extend/SOURCE.json
RUN printf '%s\n' '__SYNCEXTEND_SYNCD_SHA256__  /usr/local/bin/syncd' '__SYNCEXTEND_ENTRYPOINT_SHA256__  /usr/local/bin/sync-extend-entrypoint' '__SYNCEXTEND_HEALTHCHECK_SHA256__  /usr/local/bin/sync-extend-healthcheck' '__SYNCEXTEND_SOURCE_SHA256__  /usr/share/sync-extend/SOURCE.json' | sha256sum -c -
USER 65532:65532
WORKDIR /state
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/sync-extend-entrypoint"]
