FROM docker.io/library/debian:13-slim
RUN groupadd --system --gid 65532 jaunt \
    && useradd --system --uid 65532 --gid 65532 --no-create-home --home-dir /var/lib/jaunt --shell /usr/sbin/nologin jaunt
COPY jaunt-agent /usr/local/bin/jaunt-agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/jaunt-agent"]
CMD ["--help"]
