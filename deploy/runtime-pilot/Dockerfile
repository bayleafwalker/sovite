# syntax=docker/dockerfile:1.7
# Pass an independently reviewed, digest-pinned Debian-based Python 3.12 image.
ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE} AS guest
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY sovite/runtime_pilot/guest.py /app/probe.py
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["python", "-I", "/app/probe.py"]

FROM ${PYTHON_IMAGE} AS tools
ADD --checksum=sha256:97e13d58d2733a0e62cd2571d1d5f0c02823f0d25282f08bddedf1ad9c5d1736 https://github.com/fullstorydev/grpcurl/releases/download/v1.9.4/grpcurl_1.9.4_linux_x86_64.tar.gz /tmp/grpcurl.tar.gz
ADD --checksum=sha256:ec93def984a1b0e48bd7106a2a585b65587e3a12ddfab86f845806b3761f1d68 https://raw.githubusercontent.com/agent-substrate/substrate/16a64bfcacc70d0c151d3a4be810fe87632f34a5/api/ateapi/v1/ateapi.proto /tmp/ateapi.proto
RUN cd /tmp && tar -xzf grpcurl.tar.gz grpcurl && chmod 0555 grpcurl && chmod 0444 ateapi.proto && ./grpcurl -version \
    && ./grpcurl -import-path /tmp -proto ateapi.proto describe substrate.ateapi.v1.Control > /dev/null

FROM ${PYTHON_IMAGE} AS runner
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=tools /tmp/grpcurl /usr/local/bin/grpcurl
COPY --from=tools /tmp/ateapi.proto /opt/ate/ateapi.proto
COPY sovite/__init__.py sovite/runtime_boundary.py ./sovite/
COPY sovite/runtime_pilot ./sovite/runtime_pilot/
USER 65532:65532
ENTRYPOINT ["python", "-m", "sovite.runtime_pilot"]
