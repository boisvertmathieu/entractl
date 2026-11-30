package ldap

// SetPageSize changes the page size for a test and returns a restore func.
func SetPageSize(n int) func() {
	old := pageSize
	pageSize = n
	return func() { pageSize = old }
}
