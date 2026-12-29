package config

import "fmt"

func (c Config) Redacted() Config {
	out := c.Clone()
	for i := range out.Upstreams {
		out.Upstreams[i].PasswordSet = out.Upstreams[i].Password != ""
		out.Upstreams[i].Password = ""
	}
	out.MCP.TokenSet = out.MCP.Token != ""
	out.MCP.Token = ""
	out.Web.PasswordSet = out.Web.PasswordHash != ""
	out.Web.PasswordHash = ""
	return out
}

func (c *Config) RehydrateSecrets(existing Config) error {
	old := make(map[string]Upstream, len(existing.Upstreams))
	for _, upstream := range existing.Upstreams {
		old[upstream.ID] = upstream
	}
	for i := range c.Upstreams {
		upstream := &c.Upstreams[i]
		switch {
		case upstream.Password != "":
			upstream.PasswordSet = false
		case upstream.PasswordSet:
			previous, ok := old[upstream.ID]
			if !ok || previous.Password == "" {
				return fmt.Errorf("上游 %s 声明已设置密码，但原配置中不存在密码", upstream.ID)
			}
			upstream.Password = previous.Password
			upstream.PasswordSet = false
		default:
			upstream.Password = ""
			upstream.PasswordSet = false
		}
	}
	switch {
	case c.MCP.Token != "":
		c.MCP.TokenSet = false
	case c.MCP.TokenSet:
		if existing.MCP.Token == "" {
			return fmt.Errorf("MCP 声明已设置令牌，但原配置中不存在令牌")
		}
		c.MCP.Token = existing.MCP.Token
		c.MCP.TokenSet = false
	default:
		c.MCP.Token = ""
		c.MCP.TokenSet = false
	}
	switch {
	case c.Web.PasswordHash != "" && c.Web.PasswordHash != existing.Web.PasswordHash:
		return fmt.Errorf("web.password_hash 只能通过基础设置修改")
	case c.Web.PasswordSet && existing.Web.PasswordHash == "":
		return fmt.Errorf("Web 声明已设置密码，但原配置中不存在密码")
	}
	c.Web.PasswordHash = existing.Web.PasswordHash
	c.Web.PasswordSet = false
	return nil
}
