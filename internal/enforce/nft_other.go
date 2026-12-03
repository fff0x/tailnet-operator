//go:build !linux

package enforce

import "errors"

// Apply needs nftables.
func Apply(Plan) error { return errors.New("flow enforcement needs Linux") }
