#!/usr/bin/env bash
set -euo pipefail

REPO="robertguss/recon"
INSTALL_DIR="${RECON_INSTALL_DIR:-${HOME}/.local/bin}"
REQUESTED_VERSION="${RECON_VERSION:-}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Error: required command '$1' is not installed." >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Linux:x86_64|Linux:amd64)
    TARGET="x86_64-unknown-linux-gnu"
    ;;
  Darwin:arm64|Darwin:aarch64)
    TARGET="aarch64-apple-darwin"
    ;;
  Darwin:x86_64)
    TARGET="x86_64-apple-darwin"
    ;;
  *)
    echo "Error: unsupported OS/architecture (${OS}/${ARCH}). Download from https://github.com/${REPO}/releases." >&2
    exit 1
    ;;
esac

if [ -n "${REQUESTED_VERSION}" ]; then
  TAG="${REQUESTED_VERSION}"
  case "${TAG}" in
    v*) ;;
    *) TAG="v${TAG}" ;;
  esac
else
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -nE 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' | head -n 1)"
  if [ -z "${TAG}" ]; then
    echo "Error: failed to determine latest Recon release tag." >&2
    exit 1
  fi
fi

ASSET="recon-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "Downloading Recon ${TAG} (${TARGET})..."
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"

EXPECTED_SHA="$(grep -E "[[:space:]](\./)?${ASSET}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' | head -n 1)"
if [ -z "${EXPECTED_SHA}" ]; then
  echo "Error: checksum for ${ASSET} not found in SHA256SUMS.txt." >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
else
  echo "Error: neither 'sha256sum' nor 'shasum' is available to verify download integrity." >&2
  exit 1
fi

if [ "${EXPECTED_SHA}" != "${ACTUAL_SHA}" ]; then
  echo "Error: SHA-256 verification failed for ${ASSET} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
  exit 1
fi

tar -C "${TMP_DIR}" -xzf "${TMP_DIR}/${ASSET}"
mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/recon" "${INSTALL_DIR}/recon"

VERSION_OUT="$("${INSTALL_DIR}/recon" --version 2>/dev/null || echo "recon ${TAG}")"
echo "Installed ${VERSION_OUT} -> ${INSTALL_DIR}/recon"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
