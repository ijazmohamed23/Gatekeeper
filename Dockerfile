FROM python:3.11-slim

# Prevent Python from writing .pyc files and enable unbuffered output
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV SANDBOX_BASE_DIR=/tmp/gatekeeper_sandboxes

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    tar \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Gitleaks (v8.21.2)
ARG GITLEAKS_VERSION=8.21.2
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" | tar -xz -C /usr/local/bin gitleaks \
    && chmod +x /usr/local/bin/gitleaks

# Install Trivy (v0.58.2)
ARG TRIVY_VERSION=0.58.2
RUN curl -sSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" | tar -xz -C /usr/local/bin trivy \
    && chmod +x /usr/local/bin/trivy

# Install Semgrep CLI via pip
RUN pip install --no-cache-dir semgrep==1.100.0

# Set up working directory and sandbox directory
WORKDIR /workspace
RUN mkdir -p ${SANDBOX_BASE_DIR} && chmod 777 ${SANDBOX_BASE_DIR}

# Install Python requirements
COPY requirements.txt /workspace/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . /workspace/

# Expose default API port
EXPOSE 8000

# Default command runs FastAPI server via Uvicorn
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
