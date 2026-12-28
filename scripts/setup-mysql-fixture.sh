#!/usr/bin/env bash
# Linux x86_64 CI only. Never use an existing database or system MySQL account.
set -euo pipefail
base="mysql-8.4.13-linux-glibc2.28-x86_64-minimal"
work=$(mktemp -d "${RUNNER_TEMP:?}/mysql.XXXXXXXX")
cd "$work"
for source in "https://cdn.mysql.com/Downloads/MySQL-8.4" "https://downloads.mysql.com/archives/get/p/23/file"; do
  if curl --proto '=https' --proto-redir '=https' --retry 2 --max-time 180 -fsSL "$source/$base.tar.xz" -o mysql.tar.xz; then
    break
  fi
done
echo "5dfbb764f731df40ef9e4f5d69aed32bdac8ba1af20bd96b7d40a942d83d4ed2  mysql.tar.xz" | sha256sum -c -
tar -xJf mysql.tar.xz
ln -s /usr/lib/x86_64-linux-gnu/libaio.so.1t64 "$work/libaio.so.1"
LD_LIBRARY_PATH="$work" "$work/$base/bin/mysqld" --version
echo "LD_LIBRARY_PATH=$work" >> "${GITHUB_ENV:?}"
echo "VEILWAY_MYSQL_BASEDIR=$work/$base" >> "$GITHUB_ENV"
