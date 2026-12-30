// SPDX-License-Identifier: Apache-2.0

// Package sdk bundles the same standalone clients distributed in the repository.
package sdk

import "embed"

// Clients contains just the two public client modules, never examples or tests.
//
//go:embed python/sylenix_guard.py ts/sylenix_guard.ts
var Clients embed.FS
