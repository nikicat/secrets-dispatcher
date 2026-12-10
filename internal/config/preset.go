package config

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"

	"github.com/nikicat/secrets-dispatcher/docs/presets"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
)

// The name of a preset that ships in the binary, such as github (ADR 0023).
type PresetName string

// Errors when the binary has no preset of the name.
func (n *PresetName) UnmarshalText(text []byte) error {
	if _, err := fs.Stat(presets.Files, string(text)+".yaml"); err != nil {
		return fmt.Errorf("no preset %q", text)
	}
	*n = PresetName(text)
	return nil
}

// An API of the config, written out in full or named by its preset (ADR 0023).
type HTTPAPIEntry struct {
	Preset              PresetName `yaml:"preset,omitempty"`
	httpproxy.APIConfig `yaml:",inline"`
}

type HTTPAPIEntries []HTTPAPIEntry

type servedAPIs struct {
	apis  httpproxy.APIConfigs
	rules []approval.ConfigRule
}

// Returns the entries' APIs and their presets' rules with own. A preset's deny
// rules come before own, and its other rules after (ADR 0023). Errors as
// HTTPAPIEntry.served does, naming the entry.
func (es HTTPAPIEntries) resolve(own []approval.ConfigRule) (servedAPIs, error) {
	var apis httpproxy.APIConfigs
	var presetRules []approval.ConfigRule
	for i, e := range es {
		p, err := e.served()
		if err != nil {
			return servedAPIs{}, fmt.Errorf("http_apis[%d]: %w", i, err)
		}
		apis = append(apis, p.api)
		presetRules = append(presetRules, p.rules...)
	}
	isDeny := func(r approval.ConfigRule) bool { return r.Action == approval.RuleDeny }
	others := slices.DeleteFunc(slices.Clone(presetRules), isDeny)
	deny := slices.DeleteFunc(presetRules, func(r approval.ConfigRule) bool { return !isDeny(r) })
	return servedAPIs{apis, slices.Concat(deny, own, others)}, nil
}

// Returns the entry's API and its preset's rules. Errors as loadPreset and
// mergedInto do, naming the preset.
func (e HTTPAPIEntry) served() (preset, error) {
	if e.Preset == "" {
		return preset{e.APIConfig, nil}, nil
	}
	p, err := loadPreset(e.Preset)
	if err == nil {
		p.api, err = e.mergedInto(p.api)
	}
	if err != nil {
		return preset{}, fmt.Errorf("preset %s: %w", e.Preset, err)
	}
	return p, nil
}

// Returns the preset's API with the entry's additions. Errors when the entry
// names the API, or adds an operation or lookup that the preset already has.
func (e HTTPAPIEntry) mergedInto(api httpproxy.APIConfig) (httpproxy.APIConfig, error) {
	if e.Name != "" {
		return api, errors.New("a preset names its API, and its rules match that name")
	}
	if e.Hosts != nil {
		api.Hosts = e.Hosts
	}
	if e.Routes != nil {
		api.Routes = e.Routes
	}
	if e.Secret != nil {
		api.Secret = e.Secret
	}
	for _, op := range e.Operations {
		if slices.ContainsFunc(api.Operations, func(o httpproxy.Operation) bool { return o.Name == op.Name }) {
			return api, fmt.Errorf("operation %s: the preset has one", op.Name)
		}
	}
	api.Operations = append(api.Operations, e.Operations...)
	if len(e.Lookups) > 0 {
		lookups := maps.Clone(api.Lookups)
		if lookups == nil {
			lookups = map[httpproxy.LookupName]httpproxy.LookupConfig{}
		}
		for name, l := range e.Lookups {
			if _, ok := lookups[name]; ok {
				return api, fmt.Errorf("lookup %s: the preset has one", name)
			}
			lookups[name] = l
		}
		api.Lookups = lookups
	}
	return api, nil
}

type preset struct {
	api   httpproxy.APIConfig
	rules []approval.ConfigRule
}

// Returns the embedded preset of the name. Errors when its file is not one API
// written out in full.
func loadPreset(name PresetName) (preset, error) {
	data, err := fs.ReadFile(presets.Files, string(name)+".yaml")
	if err != nil {
		return preset{}, err
	}
	cfg, err := parseConfig(data)
	if err != nil {
		return preset{}, err
	}
	apis := cfg.Serve.HTTPAPIs
	if len(apis) != 1 || apis[0].Preset != "" {
		return preset{}, errors.New("declares no single API")
	}
	return preset{apis[0].APIConfig, cfg.Serve.Rules}, nil
}
