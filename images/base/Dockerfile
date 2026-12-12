FROM debian:bookworm-slim

ARG HARNESSES="opencode,agy"
ARG HARNESS=""
ARG WITH_REX="true"
ARG WITH_TAILSCALE="false"

RUN apt-get update && apt-get install -y --no-install-recommends \
	bash \
	ca-certificates \
	curl \
	git \
	jq \
	less \
	openssh-client \
	procps \
	ripgrep \
	tar \
	unzip \
	&& rm -rf /var/lib/apt/lists/* \
	&& groupadd --gid 1000 ada \
	&& useradd --uid 1000 --gid 1000 --create-home --home-dir /home/ada --shell /bin/bash ada \
	&& mkdir -p /workspace /etc/ada /home/ada/.local/bin \
	&& chown -R ada:ada /workspace /home/ada

COPY ada-pr /usr/local/bin/ada-pr
COPY ada-down /usr/local/bin/ada-down
COPY agent-instructions.md /etc/ada/agent-instructions.md
COPY antigravity-settings.json /etc/ada/antigravity-settings.json
COPY entrypoint.sh /entrypoint.sh

RUN chmod +x /usr/local/bin/ada-pr /usr/local/bin/ada-down /entrypoint.sh \
	&& if [ "$WITH_TAILSCALE" = "true" ]; then \
		HARNESSES="" HARNESS="" WITH_REX="false" WITH_TAILSCALE="true" /entrypoint.sh --install-only; \
	fi \
	&& if [ "$WITH_REX" = "true" ]; then \
		HARNESSES="" HARNESS="" WITH_REX="true" WITH_TAILSCALE="false" /entrypoint.sh --install-only \
		&& if [ -x /root/.local/bin/rex ] && [ ! -e /usr/local/bin/rex ]; then \
			mv /root/.local/bin/rex /usr/local/bin/rex; \
		fi; \
	fi

USER ada

ENV HOME="/home/ada" \
	PATH="/home/ada/.local/bin:/home/ada/.opencode/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
	CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
	DISABLE_AUTOUPDATER=1

RUN HARNESSES="$HARNESSES" HARNESS="$HARNESS" WITH_REX="$WITH_REX" WITH_TAILSCALE="false" /entrypoint.sh --install-only

WORKDIR /workspace
ENTRYPOINT ["/entrypoint.sh"]
