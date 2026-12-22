#!/usr/bin/env bash
# Writes a CycloneDX SBOM for each published package of one version: @agent-custody/receipts, @agent-custody/state, and
# agent-custody on PyPI. It reads what the registries serve, not this checkout, so that the SBOM is of what people
# install, and any past version can have one. The npm ones hold the versions that an install resolves to at that moment.
# Nothing is installed or run: npm resolves the tree only.
#   .github/scripts/sbom.sh <version> <output directory>
set -euo pipefail

version=${1:?usage: sbom.sh <version> <output directory>}
mkdir -p "${2:?usage: sbom.sh <version> <output directory>}"
out=$(cd "$2" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for package in receipts state; do
  mkdir "$work/$package"
  cd "$work/$package"
  npm pack --loglevel=error "@agent-custody/$package@$version" > /dev/null
  tar xzf ./*.tgz
  cd package
  # an install of the package never brings these, and npm would resolve them too
  npm pkg delete devDependencies
  npm install --package-lock-only --ignore-scripts --no-audit --no-fund --loglevel=error
  npm sbom --package-lock-only --sbom-format cyclonedx --sbom-type library > "$out/agent-custody-$package-$version.cdx.json"
done

# The Python package needs nothing. The `verify` extra is what its verifier needs; the other extras are frameworks that
# the user brings.
mkdir "$work/python"
cd "$work/python"
cat > pyproject.toml <<EOF
[project]
name = "agent-custody-sbom"
version = "0"
requires-python = ">=3.10"
dependencies = ["agent-custody[verify]==$version"]
EOF
uv lock --quiet --no-config
uv export --quiet --no-config --preview-features sbom-export --format cyclonedx1.5 --output-file "$out/agent-custody-python-$version.cdx.json" > /dev/null

# npm names the root after its directory, and uv roots the tree at the project above. Each file is rooted at the package
# it is for, and names who supplies it.
supplier='{"name": "Charioteer Consulting Ltd", "url": ["https://agent-custody.dev"]}'
for package in receipts state python; do
  file="$out/agent-custody-$package-$version.cdx.json"
  jq --argjson supplier "$supplier" --arg package "$package" '
    if $package == "python" then
      .metadata.component["bom-ref"] as $project
      | (.components[] | select(.name == "agent-custody")) as $root
      | .metadata.component = $root + {licenses: [{license: {id: "Apache-2.0"}}]}
      | .components |= map(select(.["bom-ref"] != $root["bom-ref"]))
      | .dependencies |= map(select(.ref != $project))
    else .metadata.component.name = "@agent-custody/" + $package end
    # npm lists a package once for each place it is installed in; the format takes one entry for each
    | .components |= unique_by(.["bom-ref"])
    | .dependencies |= (group_by(.ref) | map({ref: .[0].ref, dependsOn: (map(.dependsOn // []) | add | unique)}))
    | .metadata.supplier = $supplier | .metadata.component.supplier = $supplier' "$file" > "$work/sbom.json"
  mv "$work/sbom.json" "$file"
  jq -r '"\(.metadata.component.name) \(.metadata.component.version): \(.components | length) components"' "$file"
done
