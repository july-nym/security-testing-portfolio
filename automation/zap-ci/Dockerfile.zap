# Custom ZAP image baked with this project's scan policies and config.
#
# Why a custom image instead of plain zaproxy/zap-stable: so the scan policies, rules
# file, and accepted-alert list ship WITH the scanner and are version-pinned alongside it.
# A scan you can't reproduce byte-for-byte is a scan you can't trust to gate a pipeline.

FROM zaproxy/zap-stable:2.15.0

LABEL org.opencontainers.image.title="security-testing-portfolio-zap" \
      org.opencontainers.image.description="ZAP preloaded with project scan policies" \
      org.opencontainers.image.source="https://github.com/<you>/security-testing-portfolio"

USER root

# Bring in the scan configs and the accepted-alerts rules file. These are reviewed in PRs,
# so any loosening of the gate is visible in a diff rather than buried in runtime flags.
COPY automation/zap-python/scan_config/ /zap/scan_config/
COPY .zap/ /zap/.zap/

# Reports get written here; mount a volume over it at run time (see docker-compose.yml).
RUN mkdir -p /zap/wrk && chown -R zap:zap /zap/wrk /zap/scan_config

USER zap

# Default to the SAFE passive baseline. Anyone wanting the active scan has to ask for it
# explicitly — defaults should fail safe, not fail aggressive.
ENV ZAP_PORT=8090
EXPOSE 8090

ENTRYPOINT ["zap-baseline.py"]
CMD ["-t", "http://juice-shop:3000", "-I", "-a", \
     "-c", "/zap/.zap/baseline-rules.tsv", \
     "-r", "/zap/wrk/baseline.html", "-J", "/zap/wrk/baseline.json"]
