package engine

import (
	"regexp"
	"sync"
)

type CompiledRules map[string]*regexp.Regexp

var (
	compiledRules     CompiledRules
	compiledRulesOnce sync.Once
)

var DefaultRules = map[string][]string{
	"sql_injection": {
		`(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|UNION|WHERE|JOIN)\b`,
		`(?i)'(\s*OR\s*|\s*AND\s*)'`,
		`(?i)--\s*$`,
		`(?i);(DROP|DELETE|INSERT|UPDATE)`,
		`(?i)(UNION\s+ALL\s+SELECT)`,
		`(?i)(\bOR\b|\bAND\b).*(=|>|<|LIKE)`,
		`(?i)'(\s*OR\s*'1'\s*=\s*'1)`,
		`(?i)SLEEP\s*\(`,
		`(?i)BENCHMARK\s*\(`,
		`(?i)EXEC\s*\(`,
		`(?i)xp_cmdshell`,
		`(?i)0x[0-9a-f]+`,
	},

	"xss": {
		`(?i)<script[^>]*>`,
		`(?i)javascript:`,
		`(?i)onerror\s*=`,
		`(?i)onload\s*=`,
		`(?i)onclick\s*=`,
		`(?i)onmouseover\s*=`,
		`(?i)<iframe`,
		`(?i)<object`,
		`(?i)<embed`,
		`(?i)eval\s*\(`,
		`(?i)expression\s*\(`,
		`(?i)url\s*\(`,
		`(?i)src\s*=.*javascript:`,
		`(?i)data\s*=.*text/html`,
	},

	"path_traversal": {
		`(?i)\.\./`,
		`(?i)\.\.\\`,
		`(?i)%2e%2e%2f`,
		`(?i)%2e%2e%5c`,
		`(?i)\.\.%2f`,
		`(?i)\.\.%5c`,
		`(?i)/etc/passwd`,
		`(?i)/etc/shadow`,
		`(?i)c:\\windows`,
		`(?i)c:\\boot`,
		`(?i)/proc/self`,
		`(?i)/proc/cmdline`,
	},

	"command_injection": {
		`(?i);\s*cat\s+`,
		`(?i);\s*ls\s+`,
		`(?i);\s*wget\s+`,
		`(?i);\s*curl\s+`,
		`(?i);\s*sh\s+`,
		`(?i);\s*bash\s+`,
		`(?i);\s*python\s+`,
		`(?i);\s*perl\s+`,
		`(?i);\s*ruby\s+`,
		`(?i);\s*nc\s+`,
		`(?i)\|\s*cat\s+`,
		`(?i)\|\s*ls\s+`,
		`(?i)` + "`" + `.+` + "`",
		`(?i)\$\(.*\)`,
		`(?i)\{.*\}`,
	},

	"rce": {
		`(?i)eval\s*\(`,
		`(?i)exec\s*\(`,
		`(?i)system\s*\(`,
		`(?i)passthru\s*\(`,
		`(?i)shell_exec\s*\(`,
		`(?i)assert\s*\(`,
		`(?i)preg_replace.*e`,
		`(?i)create_function`,
		`(?i)call_user_func`,
	},

	"ssrf": {
		`(?i)http://localhost`,
		`(?i)http://127\.0\.0\.1`,
		`(?i)http://0\.0\.0\.0`,
		`(?i)http://::1`,
		`(?i)169\.254\.169\.254`,
		`(?i)metadata\.googleinternal`,
		`(?i)file://`,
		`(?i)gopher://`,
		`(?i)dict://`,
	},

	"xxe": {
		`(?i)<!ENTITY`,
		`(?i)<!DOCTYPE[^>]*\[`,
		`(?i)SYSTEM\s+"`,
		`(?i)PUBLIC\s+"-//`,
		`(?i)%20ENTITY`,
	},

	"ssti": {
		`(?i)\{\{.*\}\}`,
		`(?i)\{%.*%\}`,
		`(?i) FluidTemplate`,
		`(?i)Security\.txt`,
	},

	"scanner": {
		`(?i)sqlmap`,
		`(?i)nikto`,
		`(?i)burp`,
		`(?i)dirbuster`,
		`(?i)gobuster`,
		`(?i)nuclei`,
		`(?i)wfuzz`,
		`(?i)hydra`,
		`(?i)nmap`,
		`(?i)masscan`,
		`(?i)zgrab`,
		`(?i)wappalyzer`,
	},

	"account_takeover": {
		`(?i)/wp-login\.php`,
		`(?i)/admin`,
		`(?i)/administrator`,
		`(?i)/login`,
		`(?i)/auth`,
		`(?i)/signin`,
		`(?i)/reset`,
		`(?i)/forgot`,
		`(?i)/password`,
	},

	"buffer_overflow": {
		`^[A-Za-z0-9+/]{10000,}$`,
	},
}

func GetCompiledRules() CompiledRules {
	compiledRulesOnce.Do(func() {
		compiledRules = make(CompiledRules)
		for category, patterns := range DefaultRules {
			if len(patterns) > 0 {
				combined := ""
				for i, pattern := range patterns {
					if i > 0 {
						combined += "|"
					}
					combined += "(" + pattern + ")"
				}
				if re, err := regexp.Compile(combined); err == nil {
					compiledRules[category] = re
				}
			}
		}
	})
	return compiledRules
}

func CompileRulesFromMap(rules map[string][]string) (CompiledRules, error) {
	compiled := make(CompiledRules)
	for category, patterns := range rules {
		if len(patterns) > 0 {
			combined := ""
			for i, pattern := range patterns {
				if i > 0 {
					combined += "|"
				}
				combined += "(" + pattern + ")"
			}
			if re, err := regexp.Compile(combined); err != nil {
				return nil, err
			} else {
				compiled[category] = re
			}
		}
	}
	return compiled, nil
}
