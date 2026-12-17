# A rootcard home (rootcard.org by default): one static binary with the site and the host embedded.
# Another home: docker build --build-arg ROOTCARD_HOME=homes/example/home.toml .
# Base images by digest (the tag is for people); to update, resolve the tag's index digest again.
FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS build
ARG ROOTCARD_HOME=home.toml
WORKDIR /src
COPY . .
RUN ROOTCARD_HOME=$ROOTCARD_HOME cargo build --release --locked

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN useradd --system --home /data rootcard && mkdir -p /data && chown rootcard /data
COPY --from=build /src/target/release/rootcard-site /usr/local/bin/rootcard-site
USER rootcard
WORKDIR /data
ENV ROOTCARD_SITE_BIND=0.0.0.0:8080 \
    ROOTCARD_SITE_DB=/data/rootcard-site.db \
    ROOTCARD_SITE_KEY_FILE=/data/host.key \
    ROOTCARD_SITE_TRUST_PROXY=1
# ROOTCARD_SITE_TRUST_PROXY=1: run behind a reverse proxy that appends the client address to X-Forwarded-For. The header
# is only taken from loopback and private addresses, but publish the port to the proxy alone, not to the internet.
# A home by invitation: -e ROOTCARD_SITE_INVITES_FILE=/data/invites.txt, then `docker exec <c> rootcard-site invite`.
# Closed: -e ROOTCARD_SITE_REGISTRATION=closed. Fewer pages: -e ROOTCARD_SITE_PAGES=minimal. See README.md.
VOLUME /data
EXPOSE 8080
CMD ["rootcard-site"]
