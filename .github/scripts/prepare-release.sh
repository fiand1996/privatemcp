#!/usr/bin/env bash
set -euo pipefail

# Normalizes tag/version inputs, validates SemVer, checks duplicate tags on
# workflow_dispatch, builds component-scoped release notes, and computes
# Docker metadata for GitHub Actions outputs.

EVENT_NAME="${GITHUB_EVENT_NAME:?}"
REF_NAME="${GITHUB_REF_NAME:-}"
RAW_VERSION="${INPUT_VERSION:-}"
CUSTOM_NOTES="${INPUT_NOTES:-}"
RAW_DRAFT="${INPUT_DRAFT:-false}"
SHORT_SHA="$(git rev-parse --short=7 HEAD)"
REPO_LC="$(printf '%s' "${GITHUB_REPOSITORY:-fiand1996/privatemcp}" | tr '[:upper:]' '[:lower:]')"

TAG_PREFIX="v"
MATCH_PATTERN="v[0-9]*"
DEFAULT_TITLE_PREFIX="PrivateMCP"
PATH_FILTERS=(apps/api apps/web packages/contracts Dockerfile package.json pnpm-lock.yaml)

if [[ "$EVENT_NAME" == "workflow_dispatch" ]]; then
  if [[ -z "${RAW_VERSION// }" ]]; then
    echo "Input 'version' is required when triggering manually." >&2
    exit 1
  fi
  CLEAN="$RAW_VERSION"
  CLEAN="${CLEAN#"$TAG_PREFIX"}"
  CLEAN="${CLEAN#v}"
  TAG="${TAG_PREFIX}${CLEAN}"
  VERSION="$CLEAN"
  IS_DISPATCH="true"
else
  TAG="$REF_NAME"
  VERSION="${TAG#"$TAG_PREFIX"}"
  IS_DISPATCH="false"
fi

if [[ ! "$VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid SemVer '$VERSION' (derived tag '$TAG'). Expected e.g. 1.0.0 or 1.0.0-rc.1" >&2
  exit 1
fi

MAJOR="${BASH_REMATCH[1]}"
MINOR="${BASH_REMATCH[2]}"
PATCH="${BASH_REMATCH[3]}"
PRERELEASE_SUFFIX="${BASH_REMATCH[4]:-}"

if [[ -n "$PRERELEASE_SUFFIX" ]]; then
  IS_PRERELEASE="true"
else
  IS_PRERELEASE="false"
fi

if [[ "$IS_DISPATCH" == "true" ]]; then
  if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
    echo "Tag '${TAG}' already exists. Refusing to overwrite an existing release." >&2
    exit 1
  fi
fi

if [[ "$IS_DISPATCH" == "true" ]]; then
  RANGE_END="HEAD"
  PREV_TAG="$(git describe --tags --abbrev=0 --match "$MATCH_PATTERN" 2>/dev/null || true)"
else
  RANGE_END="$TAG"
  PREV_TAG="$(git describe --tags --abbrev=0 --match "$MATCH_PATTERN" "${TAG}^" 2>/dev/null || true)"
fi

if [[ -n "$PREV_TAG" ]]; then
  LOG_RANGE="${PREV_TAG}..${RANGE_END}"
else
  LOG_RANGE="${RANGE_END}"
fi

COMMITS="$(git log "$LOG_RANGE" --no-merges --pretty=format:"%s (%h)" -- "${PATH_FILTERS[@]}" || true)"

NOTES_FILE="${RUNNER_TEMP:-/tmp}/release-notes-app.md"
{
  if [[ -n "${CUSTOM_NOTES// }" ]]; then
    printf '%s\n\n' "$CUSTOM_NOTES"
  fi

  FEATURES=""
  FIXES=""
  OTHERS=""

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    if [[ "$line" == *"feat"*":"* ]]; then
      FEATURES+="- ${line}"$'\n'
    elif [[ "$line" == *"fix"*":"* ]]; then
      FIXES+="- ${line}"$'\n'
    else
      OTHERS+="- ${line}"$'\n'
    fi
  done <<< "$COMMITS"

  if [[ -n "$FEATURES" ]]; then
    printf '### ✨ Features\n%s\n' "$FEATURES"
  fi
  if [[ -n "$FIXES" ]]; then
    printf '### 🐛 Bug Fixes\n%s\n' "$FIXES"
  fi
  if [[ -n "$OTHERS" ]]; then
    printf '### 🔧 Other Changes\n%s\n' "$OTHERS"
  fi
  if [[ -z "$FEATURES" && -z "$FIXES" && -z "$OTHERS" && -z "${CUSTOM_NOTES// }" ]]; then
    printf 'Maintenance release `%s`.\n\n' "$TAG"
  fi

  printf '### 🐳 Docker Image\n```bash\ndocker pull ghcr.io/%s:%s\n```\n\n' "$REPO_LC" "$VERSION"

  if [[ -n "$PREV_TAG" ]]; then
    printf '**Previous release:** `%s`\n' "$PREV_TAG"
  fi
} > "$NOTES_FILE"

DOCKER_TAGS="ghcr.io/${REPO_LC}:${VERSION}"$'\n'"ghcr.io/${REPO_LC}:sha-${SHORT_SHA}"
if [[ "$IS_PRERELEASE" == "false" ]]; then
  DOCKER_TAGS+=$'\n'"ghcr.io/${REPO_LC}:${MAJOR}.${MINOR}"$'\n'"ghcr.io/${REPO_LC}:${MAJOR}"$'\n'"ghcr.io/${REPO_LC}:latest"
fi

{
  echo "tag=${TAG}"
  echo "version=${VERSION}"
  echo "major=${MAJOR}"
  echo "minor=${MINOR}"
  echo "patch=${PATCH}"
  echo "short_sha=${SHORT_SHA}"
  echo "prev_tag=${PREV_TAG}"
  echo "is_dispatch=${IS_DISPATCH}"
  echo "is_draft=${RAW_DRAFT}"
  echo "is_prerelease=${IS_PRERELEASE}"
  echo "release_title=${DEFAULT_TITLE_PREFIX} v${VERSION}"
  echo "notes_file=${NOTES_FILE}"
  echo "docker_tags<<__EOF_TAGS__"
  printf '%s\n' "$DOCKER_TAGS"
  echo "__EOF_TAGS__"
} >> "$GITHUB_OUTPUT"
