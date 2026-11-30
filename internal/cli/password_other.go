//go:build !linux

package cli

import "errors"

// readPassword is only implemented on Linux (and WSL).
func readPassword(string) (string, error) {
	return "", errors.New("cannot prompt for the password on this system: set ENTRACTL_LDAP_PASSWORD or ldap_password_cmd")
}
