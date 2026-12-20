FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    DOTNET_ROOT=/usr/local/share/dotnet \
    PATH="/opt/venv/bin:/usr/local/share/dotnet:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    PYTHONPATH=/opt/dfworker

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    ewf-tools \
    file \
    libicu72 \
    p7zip-full \
    python3 \
    python3-pip \
    python3-venv \
    sleuthkit \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Install .NET 10.0 runtime for cross-platform EZ Tools
RUN curl -fsSL https://builds.dotnet.microsoft.com/dotnet/scripts/v1/dotnet-install.sh -o /tmp/dotnet-install.sh \
    && chmod +x /tmp/dotnet-install.sh \
    && /tmp/dotnet-install.sh --channel 10.0 --runtime dotnet --install-dir /usr/local/share/dotnet \
    && ln -sf /usr/local/share/dotnet/dotnet /usr/local/bin/dotnet \
    && rm -f /tmp/dotnet-install.sh

# Download and unpack EZ Tools into normalized /opt/eztools/<Tool> directories
RUN mkdir -p /opt/eztools /tmp/ez_dl \
    && for tool in MFTECmd PECmd LECmd JLECmd AmcacheParser AppCompatCacheParser SBECmd RBCmd; do \
        curl -fsSL "https://download.ericzimmermanstools.com/net/${tool}.zip" -o "/tmp/ez_dl/${tool}.zip" \
        && mkdir -p "/opt/eztools/${tool}" \
        && unzip -q "/tmp/ez_dl/${tool}.zip" -d "/opt/eztools/${tool}"; \
    done \
    && curl -fsSL "https://download.ericzimmermanstools.com/net/RECmd.zip" -o /tmp/ez_dl/RECmd.zip \
    && unzip -q /tmp/ez_dl/RECmd.zip -d /opt/eztools \
    && curl -fsSL "https://download.ericzimmermanstools.com/net/EvtxECmd.zip" -o /tmp/ez_dl/EvtxECmd.zip \
    && mkdir -p /tmp/ez_dl/evtx_unpack \
    && unzip -q /tmp/ez_dl/EvtxECmd.zip -d /tmp/ez_dl/evtx_unpack \
    && mv /tmp/ez_dl/evtx_unpack/EvtxeCmd /opt/eztools/EvtxECmd \
    && rm -rf /tmp/ez_dl

# Python environment for DuckDB ingestion and worker CLI
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir duckdb pytest libpff-python==20261030 dissect.esedb==3.18

COPY dfworker /opt/dfworker/dfworker
COPY tests /opt/dfworker/tests

WORKDIR /case
