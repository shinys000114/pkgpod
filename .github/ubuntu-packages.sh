#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail

# The hosted runners also have vendor repositories. Only refresh Ubuntu's
# indexes for these build dependencies, without changing the runner's files.
source_file=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s "$source_file" ]]; then
    source_file=/etc/apt/sources.list
fi
apt_options=(-o "Dir::Etc::sourcelist=$source_file" -o Dir::Etc::sourceparts=-)
sudo apt-get "${apt_options[@]}" update -qq
sudo apt-get "${apt_options[@]}" install -y --no-install-recommends "$@"
