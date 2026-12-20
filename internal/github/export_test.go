package github

// SetBaseForTest points the client at a local server, for tests of other
// packages that build a Client over their own credentials.
func (c *Client) SetBaseForTest(base string) { c.setBase(base) }
