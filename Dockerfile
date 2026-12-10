FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates xz-utils file binutils \
    squashfs-tools device-tree-compiler cpio gzip bzip2 lzop \
    mtd-utils ffmpeg \
    && rm -rf /var/lib/apt/lists/*

# Extract static Rizin binary directly into /usr/local/bin/rizin and verify during build
RUN mkdir -p /tmp/rz && cd /tmp/rz \
    && curl -fsSL "https://github.com/rizinorg/rizin/releases/download/v0.7.4/rizin-v0.7.4-static-x86_64.tar.xz" -o rz.tar.xz \
    && tar -xJf rz.tar.xz \
    && RZ_PATH=$(find /tmp/rz -type f -executable -name "rizin*" | head -n 1) \
    && mv "$RZ_PATH" /usr/local/bin/rizin \
    && chmod +x /usr/local/bin/rizin \
    && rm -rf /tmp/rz \
    && /usr/local/bin/rizin -v

WORKDIR /opt/binanvil
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

EXPOSE 8080
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*"]
