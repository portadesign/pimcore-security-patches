#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
pimcore_tag=${1:-v10.6.9}
otphp_tag=${2:-v10.0.3}
php_jwt_tag=${3:-v6.11.1}
carbon_tag=2.74.0
lcobucci_jwt_tag=4.3.0
html_to_markdown_tag=4.10.0
scheb_2fa_bundle_tag=v5.13.2
data_hub_tag=v1.7.5
email_validator_tag=3.2.6
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() { mkdir -p "$3" && gh api "repos/$1/tarball/$2" | tar xz --strip-components=1 -C "$3"; }
ordered_patches() {
  php -r '
    $extra = json_decode(file_get_contents($argv[1] . "/composer.json"), true)["extra"]["patches"][$argv[2]] ?? [];
    foreach ($extra as $patch) { echo basename($patch["url"]), "\n"; }
  ' "$root" "$1"
}
probe_minipaint() {
  local probe="$root/tests/js/minipaint-jquery-probe.cjs" bundle="$1/bundles/AdminBundle/Resources/public/js/lib/minipaint/dist/bundle.js"
  [ -f "$probe" ] && [ -f "$bundle" ] || return 0
  if ! command -v node > /dev/null 2>&1; then
    echo "SKIP minipaint jQuery probe (node not installed)"
    return 0
  fi
  if node "$probe" "$bundle" --check; then
    echo "OK   minipaint jQuery probe"
  else
    echo "FAIL minipaint jQuery probe"
    return 1
  fi
}
check() {
  local fail=0 package=$2 names name
  names=$(ordered_patches "$package")
  if [ -z "$names" ]; then
    echo "no patches listed for $package ($3)"
    return 0
  fi
  echo "-- sequential apply ($3)"
  (cd "$1" && git init -q) || fail=1
  for name in $names; do
    p="$root/patches/$name"
    if (cd "$1" && git apply --check "$p" && patch -p1 --dry-run -s < "$p" > /dev/null && git apply "$p"); then
      echo "OK   $name"
    else
      echo "FAIL $name"; fail=1
    fi
  done
  probe_minipaint "$1" || fail=1
  return $fail
}
fetch pimcore/pimcore "$pimcore_tag" "$work/pimcore"
fetch Spomky-Labs/otphp "$otphp_tag" "$work/otphp"
fetch googleapis/php-jwt "$php_jwt_tag" "$work/php-jwt"
fetch CarbonPHP/carbon "$carbon_tag" "$work/carbon"
fetch lcobucci/jwt "$lcobucci_jwt_tag" "$work/lcobucci-jwt"
fetch thephpleague/html-to-markdown "$html_to_markdown_tag" "$work/html-to-markdown"
fetch scheb/2fa-bundle "$scheb_2fa_bundle_tag" "$work/scheb-2fa-bundle"
fetch pimcore/data-hub "$data_hub_tag" "$work/data-hub"
fetch egulias/EmailValidator "$email_validator_tag" "$work/email-validator"
status=0
check "$work/pimcore" pimcore/pimcore "pimcore/pimcore $pimcore_tag" || status=1
check "$work/otphp" spomky-labs/otphp "spomky-labs/otphp $otphp_tag" || status=1
check "$work/php-jwt" firebase/php-jwt "firebase/php-jwt $php_jwt_tag" || status=1
check "$work/carbon" nesbot/carbon "nesbot/carbon $carbon_tag" || status=1
check "$work/lcobucci-jwt" lcobucci/jwt "lcobucci/jwt $lcobucci_jwt_tag" || status=1
check "$work/html-to-markdown" league/html-to-markdown "league/html-to-markdown $html_to_markdown_tag" || status=1
check "$work/scheb-2fa-bundle" scheb/2fa-bundle "scheb/2fa-bundle $scheb_2fa_bundle_tag" || status=1
check "$work/data-hub" pimcore/data-hub "pimcore/data-hub $data_hub_tag" || status=1
check "$work/email-validator" egulias/email-validator "egulias/email-validator $email_validator_tag" || status=1
exit $status
