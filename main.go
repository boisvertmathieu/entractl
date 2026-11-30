// Command entractl queries Microsoft Entra ID (Azure AD) through Microsoft Graph.
package main

import (
	"os"

	"github.com/boisvertmathieu/entractl/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(cli.Run(os.Args[1:], version))
}
