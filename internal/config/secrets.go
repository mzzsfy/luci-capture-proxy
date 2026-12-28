package config

import "fmt"

func (c Config) Redacted() Config {
	out := c.Clone()
	for i := range out.Upstreams {
		out.Upstreams[i].PasswordSet = out.Upstreams[i].Password != ""
		out.Upstreams[i].Password = ""
	}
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
	return nil
}
