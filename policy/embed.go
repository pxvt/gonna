// Package policybundle embeds the policy v7 rule set (source of truth for ABAC + RBAC).
package policybundle

import _ "embed"

//go:embed bundle-v7.json
var V7 []byte
