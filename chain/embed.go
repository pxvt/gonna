// Package chain carries the compiled test contracts.
package chain

import _ "embed"

//go:embed artifacts.json
var Artifacts []byte
