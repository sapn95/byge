package identity

// CachedTokens is how many accepted tokens a verifier remembers.
func CachedTokens(v *WorkloadVerifier) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.cache)
}

// TrackedAddresses is how many addresses have a rate of their own.
func TrackedAddresses(v *WorkloadVerifier) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.sources)
}
